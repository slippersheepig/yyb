// Package gameassist describes the GameAssist (腾讯手游助手) account service.
package gameassist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	OAuthAppID             = "wxef99873dbfab493c"
	OAuthScope             = "snsapi_login,snsapi_runtime_pcsdk"
	OAuthRedirectURI       = "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth"
	HostAppID              = "wxd44977328b36e647"
	DefaultRefreshInterval = 2 * 60 * 60
	// CefViewUserAgent is the WebView UA used on syzs_oauth callbacks (matches ClientVersion).
	CefViewUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0 CefView/1.0 (Windows; en-us) SYZSAppClient/6.10.7110.598 Safari/537.36"
)

type CallbackError struct {
	Status int
	Code   int
	Reason string
}

func (e *CallbackError) Error() string {
	if e.Code != 0 {
		if e.Reason != "" {
			return fmt.Sprintf("GameAssist code exchange HTTP %d (code=%d %s)", e.Status, e.Code, e.Reason)
		}
		return fmt.Sprintf("GameAssist code exchange HTTP %d (code=%d)", e.Status, e.Code)
	}
	return fmt.Sprintf("GameAssist code exchange HTTP %d", e.Status)
}

type ExchangeRejectedError struct{ Code int }

func (e *ExchangeRejectedError) Error() string {
	return fmt.Sprintf("GameAssist code exchange rejected: code=%d", e.Code)
}

var errNotJSONEnvelope = errors.New("not a JSON envelope")

type Credentials struct {
	OpenID       string `json:"openid"`
	AccessToken  string `json:"accesstoken"`
	RefreshToken string `json:"refreshtoken"`
	LoginType    string `json:"logintype"`
	Nickname     string `json:"nickname"`
	Scope        string `json:"scope"`
	ExpiresAt    int64  `json:"expires_at"`
	ExpiresIn    int64  `json:"expires_in"`
	ExpirySource string `json:"expiry_source,omitempty"`
}

func (c Credentials) Validate() error {
	if c.OpenID == "" || c.AccessToken == "" {
		return errors.New("invalid GameAssist credentials")
	}
	return nil
}

func ExchangeCode(ctx context.Context, client *http.Client, code, state string) (Credentials, error) {
	return ExchangeCodeWithDevice(ctx, client, code, state, "", "")
}

func ExchangeCodeWithDevice(ctx context.Context, client *http.Client, code, state, guid, qimei36 string) (Credentials, error) {
	if strings.TrimSpace(code) == "" {
		return Credentials{}, errors.New("GameAssist authorize code missing")
	}
	if client == nil {
		client = &http.Client{}
	}
	if !isNumericState(state) {
		return Credentials{}, errors.New("GameAssist exchange state must be numeric")
	}
	cb := OAuthRedirectURI + "?" + url.Values{
		"login_type":  {"wx"},
		"domain":      {"1"},
		"syzs_prefix": {""},
		"code":        {code},
		"state":       {state},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cb, nil)
	if err != nil {
		return Credentials{}, err
	}
	recorder := &hopRecorder{rt: client.Transport}
	if recorder.rt == nil {
		recorder.rt = http.DefaultTransport
	}
	hopClient := &http.Client{
		Transport:     recorder,
		Timeout:       client.Timeout,
		Jar:           client.Jar,
		CheckRedirect: client.CheckRedirect,
	}
	// 请求头对齐官方 CEF 内嵌 iframe 导航回调（HAR 6.10.7110.598）。
	req.Header.Set("Accept", BrowserAccept)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Referer", "https://open.weixin.qq.com/")
	req.Header.Set("User-Agent", CefViewUserAgent)
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Ch-Ua", `"Not(A:Brand";v="8", "Chromium";v="144"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Sec-Fetch-Dest", "iframe")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("Priority", "u=0, i")

	// 携带官方整套 .qq.com 设备 Cookie（yybClient-id / guid / qimei36 / _qimei_* /
	// nutty_uuid / appid / login_* 等）。若 Jar 已预置同名 Cookie 则交给 Jar 发送，
	// 避免重复 Cookie 名导致网关读取歧义。
	guid = strings.TrimSpace(guid)
	qimei36 = strings.TrimSpace(qimei36)
	deviceCookies := DeviceCookies(guid, qimei36)
	var jarCookies map[string]bool
	if client.Jar != nil {
		jarCookies = make(map[string]bool)
		for _, ck := range client.Jar.Cookies(req.URL) {
			jarCookies[ck.Name] = true
		}
	}
	for name, value := range deviceCookies {
		if jarCookies[name] {
			continue
		}
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}

	resp, err := hopClient.Do(req)
	if err != nil {
		// url.Error 文本会携带含一次性 code 的完整查询串，这里只记录错误类型。
		log.Printf("gameassist-callback: 回调网络错误 guid=%s err_type=%T", shortLogID(guid), err)
		return Credentials{}, errors.New("GameAssist code exchange transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		httpErr := exchangeHTTPError(resp)
		if cbErr, ok := httpErr.(*CallbackError); ok {
			// Reason 仅采集 RC_ 前缀枚举码，绝不打印响应正文（含潜在凭据）。
			log.Printf("gameassist-callback: 回调拒绝 HTTP %d code=%d reason=%s guid=%s", cbErr.Status, cbErr.Code, cbErr.Reason, shortLogID(guid))
		}
		return Credentials{}, httpErr
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1_000_001))
	if err != nil {
		return Credentials{}, errors.New("invalid GameAssist code exchange response")
	}
	creds, parseErr := parseExchange(data)
	creds.fillFromCookies(client.Jar, cb)
	creds.fillFromCookies(recorder.cookiesFor(cb), cb)
	if creds.OpenID == "" || creds.AccessToken == "" {
		fillFromHTML(&creds, data)
	}
	if creds.Validate() == nil {
		creds.LoginType = normalizeLoginType(creds.LoginType)
		if creds.LoginType == "" {
			creds.LoginType = "WX"
		}
		if creds.ExpiresAt == 0 {
			creds.ExpiresIn = DefaultRefreshInterval
			creds.ExpiresAt = time.Now().Unix() + creds.ExpiresIn
			creds.ExpirySource = "fallback"
		}
		if err := validateScope(creds.Scope); err != nil {
			return Credentials{}, err
		}
		return creds, nil
	}
	if parseErr != nil {
		if errors.Is(parseErr, errNotJSONEnvelope) {
			finalURL := "[unavailable]"
			if resp.Request != nil && resp.Request.URL != nil {
				finalURL = sanitizeURLForLog(resp.Request.URL.String())
			}
			diagErr := fmt.Errorf("invalid GameAssist code exchange response: HTTP %d type=%q len=%d hops=%v url=%s",
				resp.StatusCode, resp.Header.Get("Content-Type"), len(data), recorder.hopSummary(), finalURL)
			log.Printf("gameassist-callback: 凭据解析失败: %v", diagErr)
			return Credentials{}, diagErr
		}
		var rejected *ExchangeRejectedError
		if errors.As(parseErr, &rejected) {
			log.Printf("gameassist-callback: 换票业务拒绝 HTTP 200 code=%d guid=%s", rejected.Code, shortLogID(guid))
		} else {
			log.Printf("gameassist-callback: 换票响应校验失败 guid=%s", shortLogID(guid))
		}
		return Credentials{}, parseErr
	}
	validateErr := creds.Validate()
	if validateErr != nil {
		log.Printf("gameassist-callback: 响应缺少必要凭据字段 guid=%s", shortLogID(guid))
	}
	return Credentials{}, validateErr
}

func shortLogID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return s
	}
	return s[:8] + "…"
}

func exchangeHTTPError(resp *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) == nil {
		if raw, ok := top["code"]; ok {
			if n, err := decodeInt(raw); err == nil {
				reason := ""
				if msg := decodeString(top, "msg"); strings.HasPrefix(msg, "RC_") && len(msg) <= 64 {
					reason = msg
				}
				return &CallbackError{Status: resp.StatusCode, Code: n, Reason: reason}
			}
		}
	}
	return &CallbackError{Status: resp.StatusCode}
}

func parseExchange(data []byte) (Credentials, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Credentials{}, errNotJSONEnvelope
	}
	if raw, ok := top["code"]; ok {
		n, err := decodeInt(raw)
		if err != nil {
			return Credentials{}, errors.New("invalid GameAssist code exchange response")
		}
		if n != 0 {
			return Credentials{}, &ExchangeRejectedError{Code: n}
		}
	}
	body := top
	for _, key := range []string{"userInfo", "user_info"} {
		raw, ok := top[key]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil {
			return Credentials{}, errors.New("invalid GameAssist code exchange response")
		}
		body = nested
		break
	}
	creds := Credentials{
		OpenID:       decodeString(body, "openId", "open_id"),
		AccessToken:  decodeString(body, "accessToken", "access_token"),
		RefreshToken: decodeString(body, "refreshToken", "refresh_token"),
		LoginType:    normalizeLoginType(decodeString(body, "loginType", "login_type")),
		Nickname:     decodeString(body, "username", "nickname", "nickName"),
		Scope:        decodeString(body, "scope"),
	}
	if creds.LoginType == "" {
		creds.LoginType = "WX"
	}
	now := time.Now().Unix()
	switch {
	case decodeInt64(body, "expireTime", "expire_time") > 0:
		creds.ExpiresAt = decodeInt64(body, "expireTime", "expire_time")
		creds.ExpiresIn = creds.ExpiresAt - now
		creds.ExpirySource = "upstream"
	case decodeInt64(body, "expiresIn", "expires_in") > 0:
		creds.ExpiresIn = decodeInt64(body, "expiresIn", "expires_in")
		creds.ExpiresAt = now + creds.ExpiresIn
		creds.ExpirySource = "upstream"
	}
	return creds, nil
}

func fillFromHTML(c *Credentials, data []byte) bool {
	text := string(data)
	picked := false
	set := func(name, value string) {
		before := *c
		c.fillFromCookie(name, strings.TrimSpace(value))
		if *c != before {
			picked = true
		}
	}
	re := regexp.MustCompile(`(?i)(?:document\.cookie|setCookie)\s*[(=]\s*"((?:[^"\\]|\\.)*)"|"((?:[^"\\]|\\.)+?)"\s*,\s*"((?:[^"\\]|\\.)+?)"`)
	for _, m := range re.FindAllStringSubmatch(text, 200) {
		if m[1] != "" {
			for _, part := range strings.Split(m[1], ";") {
				kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
				if len(kv) == 2 {
					set(unquoteJS(kv[0]), unquoteJS(kv[1]))
				}
			}
			continue
		}
		set(unquoteJS(m[2]), unquoteJS(m[3]))
	}
	return picked
}

func unquoteJS(s string) string {
	if v, err := strconv.Unquote(`"` + s + `"`); err == nil {
		return v
	}
	return s
}

func cookieNames(cookies []*http.Cookie) []string {
	names := make([]string, 0, len(cookies))
	for _, ck := range cookies {
		names = append(names, ck.Name)
	}
	return names
}

type hopRecorder struct {
	rt      http.RoundTripper
	mu      sync.Mutex
	hops    []string
	cookies []*http.Cookie
}

func (h *hopRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.rt.RoundTrip(req)
	if err == nil && resp != nil {
		h.mu.Lock()
		h.hops = append(h.hops, fmt.Sprintf("%d:%s", resp.StatusCode, sanitizeURLForLog(req.URL.String())))
		h.cookies = append(h.cookies, resp.Cookies()...)
		h.mu.Unlock()
	}
	return resp, err
}

func (h *hopRecorder) hopSummary() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	summary := make([]string, 0, len(h.hops)+1)
	summary = append(summary, h.hops...)
	summary = append(summary, "set:"+strings.Join(cookieNames(h.cookies), ","))
	return summary
}

func (h *hopRecorder) cookiesFor(rawURL string) http.CookieJar {
	return &staticCookieJar{cookies: func() []*http.Cookie {
		h.mu.Lock()
		defer h.mu.Unlock()
		out := make([]*http.Cookie, len(h.cookies))
		copy(out, h.cookies)
		return out
	}()}
}

type staticCookieJar struct{ cookies []*http.Cookie }

func (j *staticCookieJar) Cookies(*url.URL) []*http.Cookie     { return j.cookies }
func (j *staticCookieJar) SetCookies(*url.URL, []*http.Cookie) {}

func sanitizeURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[unparsed]"
	}
	q := u.Query()
	for _, key := range []string{"code", "openid", "accesstoken", "refreshtoken", "access_token", "refresh_token", "open_id"} {
		if q.Get(key) != "" {
			q.Set(key, "[redacted]")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (c *Credentials) fillFromCookies(jar http.CookieJar, rawURL string) {
	if jar == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	hostURL, _ := url.Parse(OAuthRedirectURI)
	for _, target := range []*url.URL{u, hostURL} {
		if target == nil {
			continue
		}
		for _, ck := range jar.Cookies(target) {
			c.fillFromCookie(ck.Name, ck.Value)
		}
	}
}

func normalizeLoginType(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

func (c *Credentials) fillFromCookie(name, value string) {
	value = decodeCookieValue(value)
	if value == "" {
		return
	}
	switch strings.ToLower(name) {
	case "openid":
		if c.OpenID == "" {
			c.OpenID = value
		}
	case "accesstoken":
		if c.AccessToken == "" {
			c.AccessToken = value
		}
	case "refreshtoken":
		if c.RefreshToken == "" {
			c.RefreshToken = value
		}
	case "logintype":
		if c.LoginType == "" {
			c.LoginType = normalizeLoginType(value)
		}
	case "nickname":
		if c.Nickname == "" {
			c.Nickname = value
		}
	case "scope":
		if c.Scope == "" {
			c.Scope = value
		}
	case "expires_in":
		if c.ExpiresAt == 0 {
			if n, err := strconv.ParseInt(value, 10, 64); err == nil && n > 0 {
				c.ExpiresIn = n
				c.ExpiresAt = time.Now().Unix() + n
				c.ExpirySource = "upstream"
			}
		}
	}
}

func decodeCookieValue(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	if decoded, err := url.QueryUnescape(value); err == nil {
		return decoded
	}
	return value
}

func validateScope(scope string) error {
	if scope == "" {
		return nil
	}
	for _, s := range strings.Split(scope, ",") {
		if strings.TrimSpace(s) == "snsapi_runtime_pcsdk" {
			return nil
		}
	}
	return errors.New("GameAssist authorization missing mini-program scope")
}

func isNumericState(state string) bool {
	s := strings.TrimSpace(state)
	if s == "" || len(s) > 32 {
		return false
	}
	dot := false
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' && !dot && i > 0 && i < len(s)-1:
			dot = true
		default:
			return false
		}
	}
	return true
}

func RandomState() string {
	return strconv.FormatFloat(rand.Float64()*100, 'f', 14, 64)
}

func decodeString(m map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	return ""
}

func decodeInt64(m map[string]json.RawMessage, keys ...string) int64 {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var n int64
		if json.Unmarshal(raw, &n) == nil {
			return n
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			var parsed int64
			if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &parsed); err == nil {
				return parsed
			}
		}
	}
	return 0
}

func decodeInt(raw json.RawMessage) (int, error) {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var parsed int
		if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &parsed); err == nil {
			return parsed, nil
		}
	}
	return 0, fmt.Errorf("not an integer")
}
