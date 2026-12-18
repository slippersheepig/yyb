package qr

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/pcmgr"
	"yyb_go/internal/protocol"
)

const (
	appID            = "wxd44977328b36e647"
	oauthRedirectURI = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?login_type=WX"
	oauthScope       = "snsapi_login,snsapi_runtime_pcsdk"
	callbackURL      = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth"
	qrBase           = "https://open.weixin.qq.com/connect/qrcode/"
	longPollBase     = "https://long.open.weixin.qq.com/connect/l/qrconnect"

	// 腾讯自 2026-12-11 起在 pcyyb_oauth 回调上校验应用宝客户端 UA、Referer
	// 以及 guid / qimei36 Cookie；自 2026-12-14 起还要求 guid 已在应用宝设备网关登记；
	// 2026-12-15（YYB-Go-Enhanced issue #202）起进一步要求该 guid 的 subscribe
	// 长连接在回调期间仍在线，否则回调返回 403 且不下发登录 Cookie。
	// UA 与官方客户端（CefView）保持一致。
	appstoreUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0 CefView/1.0 (Windows; en-us) YYBAppClient/5.10.7600.6722 Safari/537.36"
	appstoreReferer   = "https://open.weixin.qq.com/"

	pcmgrRedirectURI = "https://security.guanjia.qq.com/login"
)

// ScanChannel describes an available WeChat scan login channel.
type ScanChannel struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Recommended bool   `json:"recommended"`
}

func ScanChannels() []ScanChannel {
	def := DefaultProduct()
	return []ScanChannel{
		{ID: "pcmgr", Name: "腾讯电脑管家", Description: "独立网关换票 · 约 30 天有效期", Recommended: def == "pcmgr"},
		{ID: "appstore", Name: "腾讯应用宝", Description: "应用宝 OAuth 授权通道", Recommended: def == "appstore"},
	}
}

// DefaultProduct returns the default scan channel ("pcmgr" unless overridden by YYB_DEFAULT_SCAN_CHANNEL).
func DefaultProduct() string {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_DEFAULT_SCAN_CHANNEL")))
	if raw == "appstore" || raw == "yyb" {
		return "appstore"
	}
	return "pcmgr"
}

// NormalizeProduct normalizes an incoming product/channel query value.
func NormalizeProduct(product string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(product)) {
	case "":
		return DefaultProduct(), nil
	case "pcmgr", "guanjia":
		return "pcmgr", nil
	case "appstore", "yyb":
		return "appstore", nil
	default:
		return "", fmt.Errorf("不支持的扫码通道: %s", product)
	}
}

var (
	uuidRE = regexp.MustCompile(`/connect/qrcode/([^"'>\s]+)`)
	errRE  = regexp.MustCompile(`wx_errcode\s*=\s*(\d+)`)
	codeRE = regexp.MustCompile(`wx_code\s*=\s*'([^']*)'`)
)

type Session struct {
	ID                 string
	Product            string
	ClientGUID         string
	State              string
	Qimei36            string
	WXUUID             string
	QRCodeURL          string
	CreatedAt          time.Time
	HTTPClient         *http.Client
	Jar                http.CookieJar
	AuthorizeCode      string
	Credentials        *protocol.LoginBufferCredentials
	LoginBuffer        string
	ConfirmedAccountID int64
	Status             string
	Error              string
	authError          error
	// deviceLink 为应用宝渠道的设备登记长连接，必须存活到 pcyyb_oauth 回调完成；
	// 由 Session.Close 在会话结束时释放。
	deviceLink *appstoreDeviceLink
	mu        sync.Mutex
	pollMu    sync.Mutex
	confirmMu sync.Mutex
}

func (s *Session) Age() time.Duration { return time.Since(s.CreatedAt) }

// Close 释放会话持有的后台资源（应用宝设备登记长连接），幂等。
// 会话被丢弃（过期 / 取消 / 确认成功 / 清理）时必须调用，否则连接会一直在线。
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	link := s.deviceLink
	s.deviceLink = nil
	s.mu.Unlock()
	link.Close()
}

// DeviceLinkAlive 报告应用宝设备登记长连接是否在线（非应用宝会话恒为 false）。
func (s *Session) DeviceLinkAlive() bool {
	s.mu.Lock()
	link := s.deviceLink
	s.mu.Unlock()
	return link.Alive()
}

func (s *Session) LockConfirm()   { s.confirmMu.Lock() }
func (s *Session) UnlockConfirm() { s.confirmMu.Unlock() }

// TryLockConfirm 非阻塞尝试占用确认锁。会话清理（prune/drop/同 guid
// 顶替）用它判断该会话是否正在 confirm：正在确认时不得 Close 其设备
// 长连接，否则回调途中连接被关、必然 403。
func (s *Session) TryLockConfirm() bool {
	if s == nil {
		return false
	}
	return s.confirmMu.TryLock()
}

func (s *Session) GetConfirmedAccountID() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ConfirmedAccountID
}

func (s *Session) SetConfirmedAccountID(id int64) {
	s.mu.Lock()
	s.ConfirmedAccountID = id
	s.mu.Unlock()
}

type ImageResult struct {
	Session    *Session
	ImageBytes []byte
}

type PollResult struct {
	Status  string `json:"status"`
	ErrCode *int   `json:"errcode,omitempty"`
	Code    string `json:"-"`
	Message string `json:"-"`
}

type Client struct {
	timeout      time.Duration
	proxyValue   string
	loginBuffers *protocol.LoginBufferClient
	// offlineMint 仅用于测试：跳过设备网关登记，直接生成 guid。
	offlineMint bool
}

func NewClient(timeout time.Duration) *Client {
	return NewClientWithProxy(timeout, "")
}

// NewClientWithProxy 构造带出网代理的扫码客户端。proxyValue 格式与
// protocol 池一致（socks5://host:port 或 http-connect://host:port）。
// subscribe 长连接、OAuth 回调与 login_buffer 请求共用同一代理出口：
// 网关把 guid 登记与源 IP 绑定时，出口不一致会直接导致回调 403，
// 因此三条链路绝不能各走各的代理/直连。
func NewClientWithProxy(timeout time.Duration, proxyValue string) *Client {
	c := &Client{
		timeout:    timeout,
		proxyValue: strings.TrimSpace(proxyValue),
	}
	c.loginBuffers = protocol.NewLoginBufferClientWithHTTPClient(
		&http.Client{Timeout: timeout, Transport: c.httpTransport()}, timeout)
	return c
}

func (c *Client) dialOptions() appstoreDialOptions {
	if c == nil {
		return appstoreDialOptions{}
	}
	return appstoreDialOptions{ProxyValue: c.proxyValue, Timeout: c.timeout}
}

// httpTransport 返回与 subscribe 长连接同出口的 HTTP Transport。
// 未配置代理时返回 nil（走 DefaultTransport 的环境变量代理，与
// subscribe 的环境变量解析保持一致）；配置了代理时禁用环境变量代理，
// 拨号统一经 protocol.DialTCP 走该代理。
func (c *Client) httpTransport() http.RoundTripper {
	if c == nil || c.proxyValue == "" {
		return nil
	}
	proxyValue := c.proxyValue
	timeout := c.timeout
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				return nil, err
			}
			return protocol.DialTCP(ctx, host, port, timeout, proxyValue, false)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
}

func (c *Client) resolveDevice(ctx context.Context, boundGUID, boundQimei string, ensureRegistered bool) (appstoreDevice, error) {
	offline := c != nil && c.offlineMint
	return resolveAppstoreDevice(ctx, boundGUID, boundQimei, c.dialOptions(), ensureRegistered, offline)
}

func (c *Client) LoginBuffers() *protocol.LoginBufferClient { return c.loginBuffers }

func (c *Client) GetQRCodeImage(ctx context.Context) (ImageResult, error) {
	return c.GetQRCodeImageForProduct(ctx, DefaultProduct())
}

func (c *Client) GetQRCodeImageForProduct(ctx context.Context, product string) (ImageResult, error) {
	return c.GetQRCodeImageForProductWithDevice(ctx, product, "", "")
}

// GetQRCodeImageForProductWithDevice 在更新已有应用宝账号时复用其绑定的设备标识，
// 避免每次重扫都生成并登记新设备。
func (c *Client) GetQRCodeImageForProductWithDevice(ctx context.Context, product, boundGUID, boundQimei string) (ImageResult, error) {
	sess, err := c.CreateSessionForProductWithDevice(ctx, product, boundGUID, boundQimei)
	if err != nil {
		return ImageResult{}, err
	}
	data, err := c.FetchQRCodeImage(ctx, sess)
	if err != nil {
		// 会话尚未交给调用方，这里必须释放其持有的设备长连接。
		sess.Close()
		return ImageResult{}, err
	}
	return ImageResult{Session: sess, ImageBytes: data}, nil
}

func (c *Client) CreateSession(ctx context.Context) (*Session, error) {
	return c.CreateSessionForProduct(ctx, DefaultProduct())
}

func (c *Client) CreateSessionForProduct(ctx context.Context, product string) (*Session, error) {
	return c.CreateSessionForProductWithDevice(ctx, product, "", "")
}

// CreateSessionForProductWithDevice 创建扫码会话；应用宝渠道会先为本次会话分配
// （或复用 boundGUID 指定的）已登记设备 guid，并以该 guid 作为 OAuth state。
func (c *Client) CreateSessionForProductWithDevice(ctx context.Context, product, boundGUID, boundQimei string) (*Session, error) {
	resolvedProduct, err := NormalizeProduct(product)
	if err != nil {
		return nil, err
	}
	var device appstoreDevice
	if resolvedProduct == "appstore" {
		resolved, err := c.resolveDevice(ctx, boundGUID, boundQimei, true)
		if err != nil {
			return nil, err
		}
		device = resolved
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		device.Link.Close()
		return nil, err
	}
	hc := &http.Client{Timeout: c.timeout, Jar: jar, Transport: c.httpTransport()}

	var (
		state      string
		clientGUID string
		qimei36    string
		oauth      string
		ua         = "Mozilla/5.0"
	)

	switch resolvedProduct {
	case "pcmgr":
		state = "233"
		clientGUID, err = randomHex(16)
		if err != nil {
			return nil, err
		}
		oauth = "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {pcmgr.HostAppID},
			"redirect_uri":  {pcmgrRedirectURI},
			"response_type": {"code"},
			"scope":         {oauthScope},
			"state":         {state},
			"self_redirect": {"true"},
		}.Encode()
	default: // "appstore"
		// 设备 guid 必须已在应用宝网关登记且长连接在线（见 appstore_device.go），
		// 同时作为 OAuth state，回调时以 Cookie guid=<state> 一并提交；
		// qimei36 为 36 位十六进制设备指纹，与登记帧使用同一值。
		state = device.GUID
		clientGUID = device.GUID
		qimei36 = device.Qimei36
		if qimei36 == "" {
			// 与登记帧一致的真实设备指纹，绝不随机生成。
			qimei36 = appstoreQimei36()
		}
		ua = appstoreUserAgent
		oauth = "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {appID},
			"redirect_uri":  {oauthRedirectURI},
			"scope":         {oauthScope},
			"response_type": {"code"},
			"state":         {state},
			"fast_login":    {"1"},
			"self_redirect": {"true"},
		}.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauth, nil)
	if err != nil {
		device.Link.Close()
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := hc.Do(req)
	if err != nil {
		device.Link.Close()
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	m := uuidRE.FindStringSubmatch(string(body))
	if len(m) < 2 {
		device.Link.Close()
		return nil, fmt.Errorf("failed to parse WeChat QR uuid")
	}
	id, err := randomHex(16)
	if err != nil {
		device.Link.Close()
		return nil, err
	}
	wxuuid := m[1]
	return &Session{
		ID:         id,
		Product:    resolvedProduct,
		ClientGUID: clientGUID,
		State:      state,
		Qimei36:    qimei36,
		WXUUID:     wxuuid,
		QRCodeURL:  qrBase + wxuuid,
		CreatedAt:  time.Now(),
		HTTPClient: hc,
		Jar:        jar,
		Status:     "pending",

		deviceLink: device.Link,
	}, nil
}

func (c *Client) FetchQRCodeImage(ctx context.Context, sess *Session) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sess.QRCodeURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("QR image HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
}

func (c *Client) PollQRCode(ctx context.Context, sess *Session) (PollResult, error) {
	// Serialize upstream long-polls per QR session while keeping sess.mu free so
	// fast status reads or concurrent state checks never block for 28s, and do not
	// destroy the QR session on transient upstream hiccups.
	sess.pollMu.Lock()
	defer sess.pollMu.Unlock()

	sess.mu.Lock()
	if sess.LoginBuffer != "" {
		sess.mu.Unlock()
		return PollResult{Status: "confirmed"}, nil
	}
	if sess.authError != nil {
		err := sess.authError
		sess.mu.Unlock()
		return PollResult{}, err
	}
	if sess.AuthorizeCode != "" {
		code := 405
		authCode := sess.AuthorizeCode
		sess.mu.Unlock()
		return PollResult{Status: "authorized", ErrCode: &code, Code: authCode}, nil
	}
	wxUUID := sess.WXUUID
	hc := sess.HTTPClient
	sess.mu.Unlock()

	u := longPollBase + "?" + url.Values{
		"uuid": {wxUUID},
		"_":    {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	}.Encode()
	reqCtx, cancel := context.WithTimeout(ctx, 28*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return PollResult{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := hc.Do(req)
	if err != nil {
		return PollResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	text := string(body)
	errcode, code := parsePoll(text)

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.LoginBuffer != "" {
		return PollResult{Status: "confirmed"}, nil
	}
	if sess.AuthorizeCode != "" {
		c405 := 405
		return PollResult{Status: "authorized", ErrCode: &c405, Code: sess.AuthorizeCode}, nil
	}
	switch {
	case errcode != nil && *errcode == 408:
		sess.Status = "pending"
		return PollResult{Status: "pending", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 404:
		sess.Status = "scanned"
		return PollResult{Status: "scanned", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 403:
		sess.Status = "cancelled"
		return PollResult{Status: "cancelled", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 402:
		sess.Status = "expired"
		return PollResult{Status: "expired", ErrCode: errcode, Code: code}, nil
	case errcode != nil && *errcode == 405 && code != "":
		sess.AuthorizeCode = code
		sess.Status = "authorized"
		return PollResult{Status: "authorized", ErrCode: errcode, Code: code}, nil
	default:
		if len(text) > 200 {
			text = text[:200]
		}
		// Transient upstream non-errcode response: return an error so the caller
		// retries polling instead of marking the QR session terminal and deleting it.
		return PollResult{}, fmt.Errorf("unexpected WeChat QR poll response (HTTP %d)", resp.StatusCode)
	}
}

func (c *Client) GetLoginBuffer(ctx context.Context, sess *Session) (protocol.LoginBufferResult, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.LoginBuffer != "" && sess.Credentials != nil {
		return protocol.LoginBufferResult{LoginBuffer: sess.LoginBuffer, Credentials: *sess.Credentials}, nil
	}
	if sess.authError != nil {
		return protocol.LoginBufferResult{}, sess.authError
	}
	if sess.AuthorizeCode == "" && sess.Credentials == nil {
		return protocol.LoginBufferResult{}, fmt.Errorf("QR session is not authorized yet")
	}
	if sess.Product == "pcmgr" {
		if sess.Credentials == nil {
			pc, err := pcmgr.ExchangeCode(ctx, sess.HTTPClient, sess.AuthorizeCode, sess.ClientGUID)
			// 一次性 OAuth code 消费后立即清空，防止重试时重复换票。
			sess.AuthorizeCode = ""
			if err != nil {
				sess.authError = err
				return protocol.LoginBufferResult{}, err
			}
			expiresAt := pc.NextRenewAt()
			expiresIn := expiresAt - pc.RenewedAt
			if expiresIn <= 0 {
				expiresIn = 86400
			}
			sess.Credentials = &protocol.LoginBufferCredentials{
				Provider:  "pcmgr",
				PCMgr:     pc,
				OpenID:    pc.Identity(),
				Nickname:  pc.Nickname,
				ExpiresAt: expiresAt,
				ExpiresIn: expiresIn,
			}
		}
		lb, err := c.loginBuffers.FetchLoginBuffer(ctx, *sess.Credentials)
		if err != nil {
			return protocol.LoginBufferResult{}, err
		}
		sess.LoginBuffer = lb
		sess.Status = "confirmed"
		return protocol.LoginBufferResult{LoginBuffer: lb, Credentials: *sess.Credentials}, nil
	}
	if sess.Credentials == nil {
		creds, err := exchangeAppstore(ctx, sess)
		// OAuth code 是一次性的：无论换码成功还是失败都不能再用第二次，
		// 否则前端重试时会用已消费的 code 重新回调，报出“未下发 Cookie”的假因。
		sess.AuthorizeCode = ""
		if err != nil {
			sess.authError = err
			return protocol.LoginBufferResult{}, err
		}
		// 先保存凭据：即使后续 login_buffer 拉取失败，重试也只需重拉 buffer，
		// 不必重新消费 code。
		sess.Credentials = &creds
	}
	lb, err := c.loginBuffers.FetchLoginBuffer(ctx, *sess.Credentials)
	if err != nil {
		return protocol.LoginBufferResult{}, err
	}
	sess.LoginBuffer = lb
	sess.Status = "confirmed"
	return protocol.LoginBufferResult{LoginBuffer: lb, Credentials: *sess.Credentials}, nil
}

// AppstoreCallbackError 表示应用宝 OAuth 回调阶段失败。只包含可对外展示的诊断信息，
// 不携带回调 URL 与 code。
type AppstoreCallbackError struct {
	Status     int
	Reason     string
	Redirected bool
}

func (e *AppstoreCallbackError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("应用宝授权回调失败（HTTP %d）：%s", e.Status, e.Reason)
	}
	return "应用宝授权回调失败：" + e.Reason
}

// exchangeAppstore 用一次性 code 调 pcyyb_oauth 换取 openid / accesstoken Cookie。
// 腾讯在 2026-12-11 后要求请求携带应用宝客户端 UA、Referer，
// 以及与本次授权会话绑定的 guid（= state）与 qimei36 Cookie；guid 还必须已在
// 应用宝设备网关登记，且其 subscribe 长连接在回调时刻仍在线，否则回调返回 403。
// 换票成功后把设备标识写入凭据以便持久化。
func exchangeAppstore(ctx context.Context, sess *Session) (protocol.LoginBufferCredentials, error) {
	// 调用方（GetLoginBuffer）已持有 sess.mu，这里直接读取 deviceLink，不可再加锁。
	// 回调前必须做带 Pong 的在线验证（Verify），不能只看本地 Alive：
	// 半开连接会让一次性 code 被 403 吃掉。验证失败时不消费 code。
	if err := sess.deviceLink.Verify(ctx); err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "应用宝设备登记连接不可用: " + err.Error()}
	}
	guid := strings.TrimSpace(sess.ClientGUID)
	if guid == "" {
		guid = strings.TrimSpace(sess.State)
	}
	if guid == "" {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "缺少授权会话状态（state）"}
	}
	sess.ClientGUID, sess.State = guid, guid
	qimei36 := strings.TrimSpace(sess.Qimei36)
	if qimei36 == "" {
		qimei36 = appstoreQimei36()
		sess.Qimei36 = qimei36
	}
	cb := callbackURL + "?" + url.Values{
		"login_type": {"WX"},
		"code":       {sess.AuthorizeCode},
		"state":      {guid},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cb, nil)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "无法创建回调请求"}
	}
	req.Header.Set("User-Agent", appstoreUserAgent)
	req.Header.Set("Referer", appstoreReferer)
	req.AddCookie(&http.Cookie{Name: "guid", Value: guid})
	req.AddCookie(&http.Cookie{Name: "qimei36", Value: qimei36})
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "网络请求中断，授权结果未知"}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	log.Printf("[OAuth回调] guid=%s 回调响应 HTTP %d", shortGUID(guid), resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// 响应体是区分"未登记 / 出口不一致 / 其他风控"的关键证据，必须落日志
		// （不含 code，回调 URL 不打印）。
		log.Printf("[OAuth回调] guid=%s 失败响应体: %s", shortGUID(guid), strings.TrimSpace(string(body)))
		redirected := resp.Request != nil && resp.Request.Response != nil
		reason := "上游返回异常状态"
		if resp.StatusCode == http.StatusForbidden {
			reason = "回调被拒绝：设备 subscribe 长连接不在线或 guid 未登记，账号未保存"
			if redirected {
				reason = "回调跳转后的请求被拒绝（设备登记连接不在线），账号未保存"
			}
			if linkErr := sess.deviceLink.Err(); linkErr != nil {
				log.Printf("[OAuth回调] HTTP 403，设备登记连接状态: %v", linkErr)
			} else {
				log.Printf("[OAuth回调] HTTP 403 但本地连接心跳验证刚通过，优先排查登记/回调出口 IP 不一致或 qimei36 非真实设备指纹")
			}
		}
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{
			Status: resp.StatusCode, Reason: reason, Redirected: redirected,
		}
	}
	creds, err := credentialsFromJar(sess.Jar, cb)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{
			Status: resp.StatusCode, Reason: "未收到必要的登录 Cookie（openid / accesstoken）",
		}
	}
	creds.DeviceGUID = guid
	creds.DeviceQimei36 = qimei36
	return creds, nil
}

func (c *Client) RefreshLoginBuffer(ctx context.Context, creds protocol.LoginBufferCredentials) (protocol.LoginBufferResult, error) {
	return c.loginBuffers.RefreshLoginBuffer(ctx, creds)
}

func DataURIJPEG(data []byte) string {
	return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(data)
}

func parsePoll(text string) (*int, string) {
	var out *int
	if m := errRE.FindStringSubmatch(text); len(m) == 2 {
		n, _ := strconv.Atoi(m[1])
		out = &n
	}
	code := ""
	if m := codeRE.FindStringSubmatch(text); len(m) == 2 {
		code = m[1]
	}
	return out, code
}

func credentialsFromJar(jar http.CookieJar, rawURL string) (protocol.LoginBufferCredentials, error) {
	u, _ := url.Parse(rawURL)
	var cookies []*http.Cookie
	if u != nil {
		cookies = append(cookies, jar.Cookies(u)...)
	}
	hostURL, _ := url.Parse("https://yybadaccess.3g.qq.com/")
	cookies = append(cookies, jar.Cookies(hostURL)...)
	values := map[string]string{}
	for _, ck := range cookies {
		values[ck.Name] = ck.Value
	}
	openid := values["openid"]
	accessToken := values["accesstoken"]
	if openid == "" || accessToken == "" {
		return protocol.LoginBufferCredentials{}, fmt.Errorf("OAuth callback did not set required cookies")
	}
	log.Printf("[OAuth回调] openid=%s refreshtoken为空=%v expires_in=%s", openid, values["refreshtoken"] == "", values["expires_in"])
	expiresIn := int64(7200)
	if values["expires_in"] != "" {
		if n, err := strconv.ParseInt(values["expires_in"], 10, 64); err == nil && n > 0 {
			expiresIn = n
		}
	}
	return protocol.LoginBufferCredentials{
		OpenID:            openid,
		AccessToken:       accessToken,
		RefreshToken:      values["refreshtoken"],
		RefreshBusinessID: "pc_yyb",
		LoginType:         defaultString(values["logintype"], "WX"),
		Nickname:          values["nickname"],
		ExpiresAt:         time.Now().Unix() + expiresIn,
		ExpiresIn:         expiresIn,
	}, nil
}

func defaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
