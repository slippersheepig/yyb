package qr

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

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
	// 以及 guid / qimei36 Cookie；缺少任一项都会返回 403 且不下发登录 Cookie。
	appstoreUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.248 Safari/537.36 YYBAppClient/5.10.7600.6722"
	appstoreReferer   = "https://open.weixin.qq.com/"
)

var (
	uuidRE = regexp.MustCompile(`/connect/qrcode/([^"'>\s]+)`)
	errRE  = regexp.MustCompile(`wx_errcode\s*=\s*(\d+)`)
	codeRE = regexp.MustCompile(`wx_code\s*=\s*'([^']*)'`)
)

type Session struct {
	ID                 string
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
	mu                 sync.Mutex
	pollMu             sync.Mutex
	confirmMu          sync.Mutex
}

func (s *Session) Age() time.Duration { return time.Since(s.CreatedAt) }

func (s *Session) LockConfirm()   { s.confirmMu.Lock() }
func (s *Session) UnlockConfirm() { s.confirmMu.Unlock() }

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
	loginBuffers *protocol.LoginBufferClient
}

func NewClient(timeout time.Duration) *Client {
	return &Client{
		timeout:      timeout,
		loginBuffers: protocol.NewLoginBufferClient(timeout),
	}
}

func (c *Client) LoginBuffers() *protocol.LoginBufferClient { return c.loginBuffers }

func (c *Client) GetQRCodeImage(ctx context.Context) (ImageResult, error) {
	sess, err := c.CreateSession(ctx)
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
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: c.timeout, Jar: jar}
	// 每个扫码会话使用独立 state；应用宝网关会同时校验 state 与 guid/qimei36。
	state, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	qimei36, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	oauth := "https://open.weixin.qq.com/connect/qrconnect?" + url.Values{
		"appid":         {appID},
		"redirect_uri":  {oauthRedirectURI},
		"scope":         {oauthScope},
		"response_type": {"code"},
		"state":         {state},
		"fast_login":    {"1"},
		"self_redirect": {"true"},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauth, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", appstoreUserAgent)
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
	return &Session{
		ID:         id,
		State:      state,
		Qimei36:    qimei36,
		WXUUID:     wxuuid,
		QRCodeURL:  qrBase + wxuuid,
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
// 以及与本次授权会话绑定的 guid（= state）与 qimei36 Cookie。
func exchangeAppstore(ctx context.Context, sess *Session) (protocol.LoginBufferCredentials, error) {
	if sess.State == "" {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "缺少授权会话状态（state）"}
	}
	qimei36 := strings.TrimSpace(sess.Qimei36)
	if qimei36 == "" {
		var err error
		qimei36, err = randomHex(18)
		if err != nil {
			return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "无法生成设备标识"}
		}
		sess.Qimei36 = qimei36
	}
	cb := callbackURL + "?" + url.Values{
		"login_type": {"WX"},
		"code":       {sess.AuthorizeCode},
		"state":      {sess.State},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cb, nil)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "无法创建回调请求"}
	}
	req.Header.Set("User-Agent", appstoreUserAgent)
	req.Header.Set("Referer", appstoreReferer)
	req.AddCookie(&http.Cookie{Name: "guid", Value: sess.State})
	req.AddCookie(&http.Cookie{Name: "qimei36", Value: qimei36})
	resp, err := sess.HTTPClient.Do(req)
	if err != nil {
		return protocol.LoginBufferCredentials{}, &AppstoreCallbackError{Reason: "网络请求中断，授权结果未知"}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		redirected := resp.Request != nil && resp.Request.Response != nil
		reason := "上游返回异常状态"
		if resp.StatusCode == http.StatusForbidden {
			reason = "回调请求被拒绝，账号未保存"
			if redirected {
				reason = "回调跳转后的请求被拒绝，账号未保存"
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
