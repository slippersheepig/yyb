package qr

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newCallbackSession(t *testing.T, rt roundTripFunc) *Session {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Session{
		ID:            "sid",
		State:         "0123456789abcdef0123456789abcdef",
		Qimei36:       "0123456789abcdef0123456789abcdef0123",
		AuthorizeCode: "one-time-code",
		Status:        "authorized",
		Jar:           jar,
		HTTPClient:    &http.Client{Transport: rt},
	}
}

// 回调必须携带应用宝客户端 UA / Referer 与 guid / qimei36 Cookie。
func TestExchangeAppstoreSendsGatewayHeaders(t *testing.T) {
	var got *http.Request
	sess := newCallbackSession(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       http.NoBody,
			Request:    r,
		}, nil
	}))
	_, _ = exchangeAppstore(context.Background(), sess)
	if got == nil {
		t.Fatal("callback request was not sent")
	}
	if ua := got.Header.Get("User-Agent"); !strings.Contains(ua, "YYBAppClient/") {
		t.Fatalf("missing YYBAppClient user agent, got %q", ua)
	}
	if ref := got.Header.Get("Referer"); ref != appstoreReferer {
		t.Fatalf("unexpected referer %q", ref)
	}
	cookies := map[string]string{}
	for _, ck := range got.Cookies() {
		cookies[ck.Name] = ck.Value
	}
	if cookies["guid"] != sess.State {
		t.Fatalf("guid cookie = %q, want state %q", cookies["guid"], sess.State)
	}
	if len(cookies["qimei36"]) != 36 {
		t.Fatalf("qimei36 cookie length = %d, want 36", len(cookies["qimei36"]))
	}
	if q := got.URL.Query().Get("state"); q != sess.State {
		t.Fatalf("callback state = %q, want %q", q, sess.State)
	}
}

// 403 时必须返回可诊断错误，而不是笼统的“未下发 Cookie”。
func TestExchangeAppstoreReportsForbidden(t *testing.T) {
	sess := newCallbackSession(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}))
	_, err := exchangeAppstore(context.Background(), sess)
	var cbErr *AppstoreCallbackError
	if !errors.As(err, &cbErr) {
		t.Fatalf("want AppstoreCallbackError, got %v", err)
	}
	if cbErr.Status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", cbErr.Status)
	}
	if cbErr.IsDeviceRejection() {
		t.Fatal("empty 403 without -107 must not be classified as device rejection")
	}
}

func TestExchangeAppstoreClassifiesForbiddenCodes(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		redirected bool
		wantCode   int
		wantDevRej bool
		wantSubstr string
	}{
		{
			name:       "login_risk_numeric",
			body:       `{"code":-105,"msg":"risk"}`,
			wantCode:   AppstoreCodeLoginRisk,
			wantDevRej: false,
			wantSubstr: "登录风险",
		},
		{
			name:       "no_auth_quoted_device_rejection",
			body:       `{"code":"-107","msg":"no auth"}`,
			wantCode:   AppstoreCodeNoAuth,
			wantDevRej: true,
			wantSubstr: "设备标识无效或未登记",
		},
		{
			name:       "params_invalid",
			body:       `{"code":-109}`,
			wantCode:   AppstoreCodeParamsInvalid,
			wantDevRej: false,
			wantSubstr: "回调参数被拒绝",
		},
		{
			name:       "redirected_even_with_107_not_device_rejection",
			body:       `{"code":-107}`,
			redirected: true,
			wantCode:   0,
			wantDevRej: false,
			wantSubstr: "回调跳转后的请求被拒绝",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := newCallbackSession(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				req := r
				if tc.redirected {
					clone := *r
					clone.Response = &http.Response{StatusCode: http.StatusFound}
					req = &clone
				}
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(tc.body)),
					Request:    req,
				}, nil
			}))
			_, err := exchangeAppstore(context.Background(), sess)
			var cbErr *AppstoreCallbackError
			if !errors.As(err, &cbErr) {
				t.Fatalf("want AppstoreCallbackError, got %v", err)
			}
			if cbErr.Code != tc.wantCode {
				t.Fatalf("Code = %d, want %d", cbErr.Code, tc.wantCode)
			}
			if cbErr.IsDeviceRejection() != tc.wantDevRej {
				t.Fatalf("IsDeviceRejection() = %v, want %v", cbErr.IsDeviceRejection(), tc.wantDevRej)
			}
			if !strings.Contains(cbErr.Error(), tc.wantSubstr) {
				t.Fatalf("Error() = %q, want substring %q", cbErr.Error(), tc.wantSubstr)
			}
		})
	}
}

// OAuth code 一次性：失败后不得再次用于回调。
func TestGetLoginBufferDoesNotReuseCode(t *testing.T) {
	calls := 0
	sess := newCallbackSession(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}))
	c := &Client{loginBuffers: nil}
	_, err1 := c.GetLoginBuffer(context.Background(), sess)
	if err1 == nil {
		t.Fatal("expected first attempt to fail")
	}
	if sess.AuthorizeCode != "" {
		t.Fatal("authorize code must be cleared after exchange attempt")
	}
	_, err2 := c.GetLoginBuffer(context.Background(), sess)
	if calls != 1 {
		t.Fatalf("callback sent %d times, want 1", calls)
	}
	if !errors.Is(err2, err1) {
		t.Fatalf("second attempt should return the original callback error, got %v", err2)
	}
}
