package qr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/gameassist"
	"yyb_go/internal/pcmgr"
	"yyb_go/internal/protocol"
	"yyb_go/internal/qbbrowser"
)

const (
	AppID             = "wxd44977328b36e647"
	OAuthRedirectURI  = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?login_type=WX"
	OAuthScope        = "snsapi_login,snsapi_runtime_pcsdk"
	callbackURL       = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth"
	appstoreUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0 CefView/1.0 (Windows; en-us) YYBAppClient/5.10.8300.6980 Safari/537.36"
	appstoreReferer   = "https://open.weixin.qq.com/"
	qrBase            = "https://open.weixin.qq.com/connect/qrcode/"
	longPollBase      = "https://long.open.weixin.qq.com/connect/l/qrconnect"
	qrPollWait        = 35 * time.Second
	qrPollLimit       = 40 * time.Second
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
		{ID: "pcmgr", Name: "腾讯电脑管家", Description: "独立网关换票 · 约 30 天长效期", Recommended: def == "pcmgr"},
		{ID: "appstore", Name: "腾讯应用宝", Description: "应用宝 PC 订阅通道 · 真实设备签发", Recommended: def == "appstore"},
		{ID: "gameassist", Name: "腾讯手游助手", Description: "手游助手 v3 独立网关通道", Recommended: def == "gameassist"},
		{ID: "qbbrowser", Name: "QQ浏览器", Description: "QQ浏览器 PBProxy 独立授权通道", Recommended: def == "qbbrowser"},
	}
}

func DefaultProduct() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("YYB_DEFAULT_SCAN_CHANNEL"))) {
	case "appstore", "yyb":
		return "appstore"
	case "gameassist", "syzs":
		return "gameassist"
	case "qbbrowser", "qb":
		return "qbbrowser"
	default:
		return "pcmgr"
	}
}

func NormalizeProduct(product string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(product)) {
	case "":
		return DefaultProduct(), nil
	case "pcmgr", "guanjia":
		return "pcmgr", nil
	case "appstore", "yyb":
		return "appstore", nil
	case "gameassist", "syzs":
		return "gameassist", nil
	case "qbbrowser", "qb":
		return "qbbrowser", nil
	default:
		return "", fmt.Errorf("不支持的扫码通道: %s", product)
	}
}

func isAppstoreProduct(product string) bool { return product == "" || product == "appstore" }

var (
	uuidRE = regexp.MustCompile(`/connect/qrcode/([^"'>\s]+)`)
	errRE  = regexp.MustCompile(`wx_errcode\s*=\s*(\d+)`)
	codeRE = regexp.MustCompile(`wx_code\s*=\s*'([^']*)'`)
)

type Session struct {
	ID                 string
	Product            string
	ClientGUID         string
	Qimei36            string
	WXUUID             string
	QRCodeURL          string
	State              string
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
	mu                 sync.Mutex
	pollMu             sync.Mutex
	confirmMu          sync.Mutex
}

func (s *Session) Age() time.Duration { return time.Since(s.CreatedAt) }

// Close is retained as a safe lifecycle hook; resident device subscriptions are
// governed by ReconcileDeviceSubscriptions / StopDeviceSubscription so confirming
// a scan session does not tear down the account's active device subscription.
func (s *Session) Close() {}

func (s *Session) DeviceLinkAlive() bool {
	if s == nil {
		return false
	}
	st := LookupDeviceSubscription(s.Product, s.ClientGUID)
	return st != nil && st.Connected
}

func (s *Session) HasAuthFailure() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authError != nil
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
	timeout        time.Duration
	transport      http.RoundTripper
	proxyValue     string
	fallbackDirect bool
	offlineMint    bool
	loginBuffers   *protocol.LoginBufferClient
}

func NewClient(timeout time.Duration) *Client {
	return NewClientWithProxy(timeout, "")
}

func NewClientWithTransport(timeout time.Duration, transport http.RoundTripper) *Client {
	if transport == nil {
		transport = http.DefaultTransport
	}
	httpClient := &http.Client{Timeout: timeout, Transport: transport}
	return &Client{
		timeout:      timeout,
		transport:    transport,
		offlineMint:  true,
		loginBuffers: protocol.NewLoginBufferClientWithHTTPClient(httpClient, timeout),
	}
}

func NewClientWithProxy(timeout time.Duration, proxyValue string) *Client {
	c, err := NewClientWithProxyFallback(timeout, proxyValue, false)
	if err != nil {
		httpClient := &http.Client{Timeout: timeout}
		return &Client{
			timeout:      timeout,
			proxyValue:   strings.TrimSpace(proxyValue),
			loginBuffers: protocol.NewLoginBufferClientWithHTTPClient(httpClient, timeout),
		}
	}
	return c
}

func NewClientWithProxyFallback(timeout time.Duration, proxyValue string, fallbackDirect bool) (*Client, error) {
	transport, err := protocol.NewHTTPTransport(proxyValue, fallbackDirect)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Timeout: timeout, Transport: transport}
	return &Client{
		timeout:        timeout,
		transport:      transport,
		proxyValue:     strings.TrimSpace(proxyValue),
		fallbackDirect: fallbackDirect,
		loginBuffers:   protocol.NewLoginBufferClientWithHTTPClient(httpClient, timeout),
	}, nil
}

func (c *Client) dialOptions() appstoreDialOptions {
	if c == nil {
		return appstoreDialOptions{}
	}
	return appstoreDialOptions{
		ProxyValue:     c.proxyValue,
		FallbackDirect: c.fallbackDirect,
		Timeout:        c.timeout,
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
		return ImageResult{}, err
	}
	return ImageResult{Session: sess, ImageBytes: data}, nil
}

func (c *Client) CreateSession(ctx context.Context) (*Session, error) {
	return c.CreateSessionForProduct(ctx, DefaultProduct())
}

func OAuthURL(product string) (string, error) {
	return oauthURLFor(product, nil)
}

func oauthURLFor(product string, device *appstoreDevice) (string, error) {
	switch product {
	case "", "appstore":
		dev := device
		if dev == nil {
			resolved, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{}, true, false)
			if err != nil {
				return "", err
			}
			dev = &resolved
		}
		return "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {AppID},
			"redirect_uri":  {OAuthRedirectURI},
			"scope":         {OAuthScope},
			"response_type": {"code"},
			"state":         {dev.GUID},
			"fast_login":    {"1"},
			"self_redirect": {"true"},
		}.Encode(), nil
	case "pcmgr":
		return "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {pcmgr.HostAppID},
			"redirect_uri":  {"https://security.guanjia.qq.com/login"},
			"response_type": {"code"},
			"scope":         {"snsapi_login,snsapi_runtime_pcsdk"},
			"state":         {"233"},
			"self_redirect": {"true"},
		}.Encode(), nil
	case "qbbrowser":
		state, err := randomHex(16)
		if err != nil {
			return "", err
		}
		return "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {qbbrowser.HostAppID},
			"redirect_uri":  {"https://go.browser.qq.com/wx-login.html"},
			"response_type": {"code"},
			"scope":         {"snsapi_login,snsapi_runtime_pcsdk"},
			"state":         {state},
			"self_redirect": {"true"},
		}.Encode(), nil
	case "gameassist":
		return "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
			"appid":         {gameassist.OAuthAppID},
			"redirect_uri":  {gameassist.OAuthRedirectURI + "?" + url.Values{"login_type": {"wx"}, "domain": {"1"}, "syzs_prefix": {""}}.Encode()},
			"response_type": {"code"},
			"scope":         {gameassist.OAuthScope},
			"state":         {gameassist.RandomState()},
			"fast_login":    {"1"},
			"self_redirect": {"true"},
			"style":         {"black"},
		}.Encode(), nil
	default:
		return "", fmt.Errorf("不支持的扫码通道: %s", product)
	}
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
	appstore := isAppstoreProduct(resolvedProduct)
	gameassistProduct := resolvedProduct == "gameassist"
	if appstore || gameassistProduct {
		if appstore {
			resolved, err := c.resolveDevice(ctx, boundGUID, boundQimei, true)
			if err != nil {
				return nil, err
			}
			device = resolved
			source := "new"
			if RealAppstoreQimei36() != "" {
				source = "env"
			} else if strings.TrimSpace(boundGUID) != "" && strings.EqualFold(strings.TrimSpace(boundGUID), device.GUID) {
				source = "bound"
			}
			log.Printf("yyb-scan: product=appstore guid=%s qimei36=%s source=%s 设备已登记", shortGUID(device.GUID), shortID(device.Qimei36), source)
		} else {
			resolved, err := resolveGameAssistDevice(ctx, boundGUID, boundQimei, c.dialOptions(), true, c.offlineMint)
			if err != nil {
				return nil, err
			}
			device = resolved
		}
	}
	oauth, err := oauthURLFor(resolvedProduct, &device)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if gameassistProduct {
		seedGameAssistDeviceCookies(jar, device.GUID, device.Qimei36)
	}
	hc := &http.Client{Timeout: c.timeout, Jar: jar, Transport: c.transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauth, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if appstore {
		req.Header.Set("User-Agent", appstoreUserAgent)
	}
	if gameassistProduct {
		req.Header.Set("User-Agent", gameassist.CefViewUserAgent)
		req.Header.Set("Referer", gameassist.QRReferer)
		req.Header.Set("Accept", gameassist.BrowserAccept)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	m := uuidRE.FindStringSubmatch(string(body))
	if len(m) < 2 {
		return nil, fmt.Errorf("failed to parse WeChat QR uuid")
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	wxuuid := m[1]
	state := ""
	if parsed, perr := url.Parse(oauth); perr == nil {
		state = parsed.Query().Get("state")
	}
	guid := ""
	qimei36 := ""
	if appstore {
		guid = device.GUID
		state = device.GUID
		qimei36 = device.Qimei36
		if qimei36 == "" {
			qimei36 = EffectiveAppstoreQimei36(guid, "")
		}
	} else if gameassistProduct {
		guid = device.GUID
		qimei36 = device.Qimei36
	} else {
		guid, err = randomHex(16)
		if err != nil {
			return nil, err
		}
	}
	return &Session{
		ID:         id,
		Product:    resolvedProduct,
		ClientGUID: guid,
		Qimei36:    qimei36,
		WXUUID:     wxuuid,
		QRCodeURL:  qrBase + wxuuid,
		State:      state,
		CreatedAt:  time.Now(),
		HTTPClient: hc,
		Jar:        jar,
		Status:     "pending",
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
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if err := validateQRCodeImage(data); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *Client) PollQRCode(ctx context.Context, sess *Session) (PollResult, error) {
	sess.pollMu.Lock()
	defer sess.pollMu.Unlock()

	sess.mu.Lock()
	if sess.LoginBuffer != "" {
		sess.mu.Unlock()
		return PollResult{Status: "confirmed"}, nil
	}
	// 已发生终止性换票失败（应用宝或手游助手等）时直接返回缓存错误，
	// 不再对已清空一次性 code 的会话继续长轮询微信。
	if sess.authError != nil {
		cachedErr := sess.authError
		sess.mu.Unlock()
		return PollResult{}, cachedErr
	}
	if sess.AuthorizeCode != "" || sess.Credentials != nil {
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
	reqCtx, cancel := context.WithTimeout(ctx, qrPollWait)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return PollResult{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	pollClient := *hc
	if pollClient.Timeout == 0 || pollClient.Timeout < qrPollLimit {
		pollClient.Timeout = qrPollLimit
	}
	resp, err := pollClient.Do(req)
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			sess.mu.Lock()
			sess.Status = "pending"
			sess.mu.Unlock()
			return PollResult{Status: "pending"}, nil
		}
		return PollResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	text := string(body)
	errcode, code := parsePoll(text)

	sess.mu.Lock()
	defer sess.mu.Unlock()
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
		sess.Status = "unknown"
		if len(text) > 200 {
			text = text[:200]
		}
		sess.Error = text
		return PollResult{Status: "unknown", ErrCode: errcode, Code: code, Message: text}, nil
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
			if err != nil {
				sess.AuthorizeCode = ""
				sess.authError = err
				return protocol.LoginBufferResult{}, err
			}
			sess.AuthorizeCode = ""
			sess.Credentials = &protocol.LoginBufferCredentials{
				Provider:               "pcmgr",
				PCMgr:                  pc,
				OpenID:                 pc.Identity(),
				Nickname:               pc.Nickname,
				ExpiresAt:              pc.NextRenewAt(),
				ExpiresIn:              pc.NextRenewAt() - pc.RenewedAt,
				RefreshTokenObservedAt: time.Now().Unix(),
			}
		}
		buffer, err := c.loginBuffers.FetchLoginBuffer(ctx, *sess.Credentials)
		if err != nil {
			return protocol.LoginBufferResult{}, err
		}
		sess.LoginBuffer = buffer
		sess.Status = "confirmed"
		return protocol.LoginBufferResult{LoginBuffer: buffer, Credentials: *sess.Credentials}, nil
	}
	if sess.Product == "qbbrowser" {
		if sess.Credentials == nil {
			result, err := qbbrowser.ExchangeCode(ctx, sess.HTTPClient, sess.AuthorizeCode)
			if err != nil {
				sess.AuthorizeCode = ""
				sess.authError = err
				return protocol.LoginBufferResult{}, err
			}
			sess.AuthorizeCode = ""
			expiresAt := int64(0)
			if result.ExpiresIn > 0 {
				expiresAt = time.Now().Unix() + result.ExpiresIn
			}
			sess.Credentials = &protocol.LoginBufferCredentials{
				Provider:               "qbbrowser",
				QBBrowser:              result.Credentials,
				OpenID:                 result.Credentials.Identity(),
				AccessToken:            result.Credentials.QBAccessToken,
				RefreshToken:           result.Credentials.WXRefreshToken,
				ExpiresIn:              result.ExpiresIn,
				ExpiresAt:              expiresAt,
				ExpirySource:           "upstream",
				LoginType:              "WX",
				RefreshTokenObservedAt: time.Now().Unix(),
			}
		}
		buffer, err := c.loginBuffers.FetchLoginBuffer(ctx, *sess.Credentials)
		if err != nil {
			return protocol.LoginBufferResult{}, err
		}
		sess.LoginBuffer, sess.Status = buffer, "confirmed"
		return protocol.LoginBufferResult{LoginBuffer: buffer, Credentials: *sess.Credentials}, nil
	}
	if sess.Product == "gameassist" {
		if sess.Credentials == nil {
			ga, err := gameassist.ExchangeCodeWithDevice(ctx, sess.HTTPClient, sess.AuthorizeCode, sess.State, sess.ClientGUID, sess.Qimei36)
			if err != nil {
				sess.AuthorizeCode = ""
				sess.authError = err
				return protocol.LoginBufferResult{}, err
			}
			sess.AuthorizeCode = ""
			sess.Credentials = &protocol.LoginBufferCredentials{
				Provider:               "gameassist",
				OpenID:                 ga.OpenID,
				AccessToken:            ga.AccessToken,
				RefreshToken:           ga.RefreshToken,
				LoginType:              defaultString(ga.LoginType, "WX"),
				Nickname:               ga.Nickname,
				ExpiresAt:              ga.ExpiresAt,
				ExpiresIn:              ga.ExpiresIn,
				RefreshTokenObservedAt: time.Now().Unix(),
				ExpirySource:           ga.ExpirySource,
				DeviceGUID:             sess.ClientGUID,
				DeviceQimei36:          sess.Qimei36,
			}
		}
		buffer, err := c.loginBuffers.FetchLoginBuffer(ctx, *sess.Credentials)
		if err != nil {
			return protocol.LoginBufferResult{}, err
		}
		sess.LoginBuffer = buffer
		sess.Status = "confirmed"
		return protocol.LoginBufferResult{LoginBuffer: buffer, Credentials: *sess.Credentials}, nil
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

const (
	// Known business error codes returned by pcyyb_oauth on HTTP 403.
	AppstoreCodeLoginRisk     = -105
	AppstoreCodeNoAuth        = -107
	AppstoreCodeParamsInvalid = -109
)

// AppstoreCallbackError contains only safe diagnostics, never the callback URL
// or raw upstream response text.
type AppstoreCallbackError struct {
	Status     int
	Code       int
	Reason     string
	Redirected bool
}

func (e *AppstoreCallbackError) Error() string {
	if e.Status != 0 {
		if e.Code != 0 {
			return fmt.Sprintf("应用宝授权回调失败（HTTP %d，code=%d）：%s", e.Status, e.Code, e.Reason)
		}
		return fmt.Sprintf("应用宝授权回调失败（HTTP %d）：%s", e.Status, e.Reason)
	}
	return "应用宝授权回调失败：" + e.Reason
}

// IsDeviceRejection reports whether an HTTP 403 callback refusal indicates an
// invalid, stale, or unregistered device identity rather than account risk
// control (e.g. -105) or parameter rejection (e.g. -109).
func (e *AppstoreCallbackError) IsDeviceRejection() bool {
	return e != nil && e.Status == http.StatusForbidden && !e.Redirected &&
		e.Code == AppstoreCodeNoAuth
}

func parseAppstoreCallbackCode(body []byte) int {
	var env struct {
		Code json.RawMessage `json:"code"`
	}
	if json.Unmarshal(body, &env) != nil {
		return 0
	}
	raw := bytes.TrimSpace(env.Code)
	if len(raw) == 0 {
		return 0
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0
		}
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return 0
		}
		return n
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil {
		return 0
	}
	return n
}

func appstoreCallbackReason(status, code int, redirected bool) string {
	if status != http.StatusForbidden {
		return "上游返回异常状态"
	}
	if redirected {
		return "回调跳转后的请求被拒绝，账号未保存"
	}
	switch code {
	case AppstoreCodeLoginRisk:
		return "上游拒绝登录（账号存在登录风险，暂时无法登录 PC 应用宝），账号未保存，请使用官方客户端确认账号状态"
	case 0:
		return "回调请求被拒绝（原因未确认），账号未保存"
	case AppstoreCodeNoAuth:
		return "回调请求被拒绝（设备标识无效或未登记），账号未保存"
	case AppstoreCodeParamsInvalid:
		return "回调参数被拒绝，账号未保存（请重新扫码）"
	default:
		return "回调请求被上游拒绝，账号未保存"
	}
}

func exchangeAppstore(ctx context.Context, sess *Session) (protocol.LoginBufferCredentials, error) {
	guid := strings.TrimSpace(sess.ClientGUID)
	if guid == "" {
		guid = strings.TrimSpace(sess.State)
	}
	if guid == "" {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "缺少授权会话状态"}
	}
	sess.ClientGUID, sess.State = guid, guid
	qimei36 := strings.TrimSpace(sess.Qimei36)
	if qimei36 == "" {
		qimei36 = EffectiveAppstoreQimei36(guid, "")
		sess.Qimei36 = qimei36
	}
	cb := callbackURL + "?" + url.Values{
		"login_type": {"WX"},
		"code":       {sess.AuthorizeCode},
		"state":      {guid},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cb, nil)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "无法创建请求"}
	}
	req.Header.Set("User-Agent", appstoreUserAgent)
	req.Header.Set("Referer", appstoreReferer)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-User", "?1")
	for _, ck := range appstoreDeviceCookies(guid, qimei36) {
		req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "网络请求中断，授权结果未知"}
	}
	const maxCallbackBody = 16 << 10
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCallbackBody+1))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		redirected := resp.Request != nil && resp.Request.Response != nil
		code := 0
		if resp.StatusCode == http.StatusForbidden && !redirected && readErr == nil && len(body) <= maxCallbackBody {
			code = parseAppstoreCallbackCode(body)
		}
		log.Printf("yyb-callback: 回调拒绝 HTTP %d code=%d redirected=%t", resp.StatusCode, code, redirected)
		reason := appstoreCallbackReason(resp.StatusCode, code, redirected)
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{
			Status:     resp.StatusCode,
			Code:       code,
			Reason:     reason,
			Redirected: redirected,
		}
	}
	log.Printf("yyb-callback: 回调响应 HTTP %d", resp.StatusCode)
	creds, err := credentialsFromJar(sess.Jar, cb)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Status: resp.StatusCode, Reason: "未收到必要的登录 Cookie"}
	}
	creds.Provider = "appstore"
	creds.DeviceGUID = guid
	creds.DeviceQimei36 = qimei36
	return creds, nil
}

func (c *Client) RefreshLoginBuffer(ctx context.Context, creds protocol.LoginBufferCredentials) (protocol.LoginBufferResult, error) {
	return c.loginBuffers.RefreshLoginBuffer(ctx, creds)
}

func DataURIJPEG(data []byte) string {
	return DataURIImage(data)
}

func DataURIImage(data []byte) string {
	mime := http.DetectContentType(data)
	if !strings.HasPrefix(mime, "image/") {
		mime = "image/jpeg"
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func validateQRCodeImage(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("微信二维码接口返回空内容，可能被网络或代理拦截")
	}
	if _, format, err := image.DecodeConfig(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("微信二维码接口返回的不是有效图片，可能被网络或代理拦截（%s）", format)
	}
	return nil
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
	expiresIn := int64(7200)
	if values["expires_in"] != "" {
		if n, err := strconv.ParseInt(values["expires_in"], 10, 64); err == nil && n > 0 {
			expiresIn = n
		}
	}
	return protocol.LoginBufferCredentials{
		Provider:          "appstore",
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
