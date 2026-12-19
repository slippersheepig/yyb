package qr

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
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

	appstoreUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0 CefView/1.0 (Windows; en-us) YYBAppClient/5.10.7600.6722 Safari/537.36"
	appstoreReferer   = "https://open.weixin.qq.com/"

	pcmgrRedirectURI = "https://security.guanjia.qq.com/login"
)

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

func DefaultProduct() string {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_DEFAULT_SCAN_CHANNEL")))
	if raw == "appstore" || raw == "yyb" {
		return "appstore"
	}
	return "pcmgr"
}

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
	deviceLink         *appstoreDeviceLink
	mu                 sync.Mutex
	pollMu             sync.Mutex
	confirmMu          sync.Mutex
}

func (s *Session) Age() time.Duration { return time.Since(s.CreatedAt) }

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

func (s *Session) DeviceLinkAlive() bool {
	s.mu.Lock()
	link := s.deviceLink
	s.mu.Unlock()
	return link.Alive()
}

func (s *Session) LockConfirm()   { s.confirmMu.Lock() }
func (s *Session) UnlockConfirm() { s.confirmMu.Unlock() }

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
	offlineMint  bool
}

func NewClient(timeout time.Duration) *Client {
	return NewClientWithProxy(timeout, "")
}

// subscribe、OAuth 回调与 login_buffer 必须共用同一代理出口，否则回调 403。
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

func (c *Client) GetQRCodeImageForProductWithDevice(ctx context.Context, product, boundGUID, boundQimei string) (ImageResult, error) {
	sess, err := c.CreateSessionForProductWithDevice(ctx, product, boundGUID, boundQimei)
	if err != nil {
		return ImageResult{}, err
	}
	data, err := c.FetchQRCodeImage(ctx, sess)
	if err != nil {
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
	default:
		state = device.GUID
		clientGUID = device.GUID
		qimei36 = device.Qimei36
		if qimei36 == "" {
			device.Link.Close()
			return nil, fmt.Errorf("应用宝设备缺少 qimei36")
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
		sess.AuthorizeCode = ""
		if err != nil {
			sess.authError = err
			return protocol.LoginBufferResult{}, err
		}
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

func exchangeAppstore(ctx context.Context, sess *Session) (protocol.LoginBufferCredentials, error) {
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
	qimei36 := normalizeAppstoreQimei36(sess.Qimei36)
	if qimei36 == "" {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "应用宝会话缺少设备 qimei36"}
	}
	sess.Qimei36 = qimei36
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
	for _, ck := range appstoreDeviceCookies(guid, qimei36) {
		req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				log.Printf("[OAuth回调] guid=%s 连接 local=%s remote=%s reused=%v",
					shortGUID(guid), info.Conn.LocalAddr(), info.Conn.RemoteAddr(), info.Reused)
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	log.Printf("[OAuth回调] guid=%s 发起回调 code_len=%d qimei36=%s…", shortGUID(guid), len(sess.AuthorizeCode), qimei36[:8])
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "网络请求中断，授权结果未知"}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	log.Printf("[OAuth回调] guid=%s 回调响应 HTTP %d", shortGUID(guid), resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[OAuth回调] guid=%s 失败响应体: %s", shortGUID(guid), strings.TrimSpace(string(body)))
		redirected := resp.Request != nil && resp.Request.Response != nil
		reason := "上游返回异常状态"
		if resp.StatusCode == http.StatusForbidden {
			var upstream struct {
				Code int    `json:"code"`
				Msg  string `json:"msg"`
			}
			_ = json.Unmarshal(body, &upstream)
			if upstream.Code == -107 {
				reason = "回调被拒绝（-107 RC_NO_AUTH_ERR：网关未认可本次授权上下文，常见原因为设备 qimei36 非真实 PC 型或与登记不一致），账号未保存"
			} else {
				reason = "回调被拒绝：设备 subscribe 长连接不在线或 guid 未登记，账号未保存"
			}
			if redirected {
				reason = "回调跳转后的请求被拒绝（设备登记连接不在线），账号未保存"
			}
			if linkErr := sess.deviceLink.Err(); linkErr != nil {
				log.Printf("[OAuth回调] HTTP 403，设备登记连接状态: %v", linkErr)
			} else {
				log.Printf("[OAuth回调] HTTP 403 且本地 subscribe 连接在线，对照上方 subscribe 与回调的 local/remote 及 proxy 模式排查出口不一致")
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
