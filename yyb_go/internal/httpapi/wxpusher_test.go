package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWxPusherBindingCallbackAndIframeAlertPush(t *testing.T) {
	t.Setenv("GIN_MODE", "test")

	var createQRCalls atomic.Int32
	var pollUIDCalls atomic.Int32
	var sendMsgCalls atomic.Int32
	var lastSentPayload map[string]any

	mockWxPusher := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/fun/create/qrcode":
			createQRCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    1000,
				"msg":     "处理成功",
				"success": true,
				"data": map[string]any{
					"code":      "qr_test_code_1",
					"url":       "https://wxpusher.example.test/qr/1.jpg",
					"shortUrl":  "https://wxpusher.example.test/s/1",
					"link":      "https://wxpusher.example.test/api/s/K7M3QX",
					"validTime": 1800,
				},
			})
		case "/api/fun/scan-qrcode-uid":
			pollUIDCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 1000,
				"msg":  "处理成功",
				"data": nil,
			})
		case "/api/send/message":
			sendMsgCalls.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastSentPayload = body
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    1000,
				"msg":     "处理成功",
				"success": true,
				"data": []map[string]any{
					{"uid": "UID_AbCdEfGh1234567890", "messageContentId": 99, "code": 1000, "status": "创建发送任务成功"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockWxPusher.Close()

	app, err := NewApp(Config{
		ResourceRoot:     t.TempDir(),
		APIToken:         "secret-api-token",
		WxPusherAppToken: "AT_test_token_123456",
		WxPusherAppName:  "测试推送应用",
		WxPusherBaseURL:  mockWxPusher.URL,
		WebDomain:        "https://yyb.example.test",
	})
	if err != nil {
		t.Fatalf("NewApp() error = %v", err)
	}
	defer app.Close()

	ctx := context.Background()
	nick := "Green"
	status := "alive"
	acc, err := app.DB().UpsertAccount(ctx, "oTestOpenID123", "dummy-buf", &nick, &nick, nil, nil, nil, &status)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	userTok, err := app.DB().CreateUserSession(ctx, acc.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateUserSession() error = %v", err)
	}

	handler := app.Handler()

	// 1. User checks WxPusher status -> creates QR & polls at most once even if called twice rapidly.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/my/wxpusher/status", nil)
		req.AddCookie(&http.Cookie{Name: "yyb_user", Value: userTok})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/my/wxpusher/status code = %d, body = %s", rec.Code, rec.Body.String())
		}
	}
	if createQRCalls.Load() != 1 {
		t.Fatalf("expected 1 createQR call (cached session), got %d", createQRCalls.Load())
	}
	if pollUIDCalls.Load() > 1 {
		t.Fatalf("expected server-side >=11s rate limit to cap pollUIDCalls <= 1, got %d", pollUIDCalls.Load())
	}

	// 2. Simulate WxPusher webhook callback with tampered extra -> must be rejected.
	badCb, _ := json.Marshal(map[string]any{
		"action": "app_subscribe",
		"data": map[string]any{
			"uid":    "UID_AbCdEfGh1234567890",
			"extra":  "999.9999999999.forgedsignature1",
			"source": "scan",
		},
	})
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/wxpusher/callback", bytes.NewReader(badCb)))
	if _, bErr := app.DB().GetWxPusherBinding(ctx, acc.ID); bErr == nil {
		t.Fatal("forged extra signature should not bind account")
	}

	// 3. Valid signed extra callback -> binds account!
	validExtra := app.signWxPusherExtra(acc.ID, time.Hour)
	goodCb, _ := json.Marshal(map[string]any{
		"action": "app_subscribe",
		"data": map[string]any{
			"uid":    "UID_AbCdEfGh1234567890",
			"extra":  validExtra,
			"source": "scan",
		},
	})
	recGood := httptest.NewRecorder()
	handler.ServeHTTP(recGood, httptest.NewRequest(http.MethodPost, "/api/wxpusher/callback", bytes.NewReader(goodCb)))
	binding, err := app.DB().GetWxPusherBinding(ctx, acc.ID)
	if err != nil || binding == nil || binding.WxPusherUID != "UID_AbCdEfGh1234567890" {
		t.Fatalf("expected valid callback to bind UID, got binding=%#v err=%v", binding, err)
	}

	// 4. Trigger QingLong /api/wx/notify JD risk alert -> verify iframe-compliant HTML & url field & cooldown.
	notifyBody, _ := json.Marshal(map[string]any{
		"ref":      acc.OpenID,
		"event":    "jd_risk",
		"risk_url": "https://safe.jd.com/dangerousVerify/index.action?token=xyz",
		"pin":      "%E5%BC%A0%E4%B8%89",
	})
	notifyReq := httptest.NewRequest(http.MethodPost, "/api/wx/notify", bytes.NewReader(notifyBody))
	notifyReq.Header.Set("Authorization", "Bearer secret-api-token")
	notifyRec := httptest.NewRecorder()
	handler.ServeHTTP(notifyRec, notifyReq)
	if notifyRec.Code != http.StatusOK || !strings.Contains(notifyRec.Body.String(), `"pushed":true`) {
		t.Fatalf("POST /api/wx/notify failed: code=%d body=%s", notifyRec.Code, notifyRec.Body.String())
	}

	content, _ := lastSentPayload["content"].(string)
	if strings.Contains(strings.ToLower(content), "<meta") || strings.Contains(strings.ToLower(content), "<body") || strings.Contains(strings.ToLower(content), "<script") {
		t.Fatalf("HTML content violates 2026-12-04 WxPusher iframe rules: %s", content)
	}
	if lastSentPayload["url"] != "https://safe.jd.com/dangerousVerify/index.action?token=xyz" {
		t.Fatalf("expected top-level url field for direct open, got %v", lastSentPayload["url"])
	}
	if !strings.Contains(content, "G****") || !strings.Contains(content, "张*") || strings.Contains(content, "Green") || strings.Contains(content, "张三") {
		t.Fatalf("expected masked usernames in WxPusher HTML, got: %s", content)
	}
	if !strings.Contains(content, "prefers-color-scheme:dark") || strings.Contains(content, "background:#ffffff") {
		t.Fatalf("expected theme-adaptive dark-mode CSS without hardcoded white bg, got: %s", content)
	}

	// Welcome message must NOT include /my link or "查看我的账号状态" button.
	_, welcomeHTML, welcomeURL := app.buildBindWelcomeMessage(acc)
	if welcomeURL != "" || strings.Contains(welcomeHTML, "/my") || strings.Contains(welcomeHTML, "查看我的账号状态") {
		t.Fatalf("welcome message should not contain /my link or button: url=%q html=%s", welcomeURL, welcomeHTML)
	}

	// Verify channel-specific notification titles & bodies (e.g. pcmgr must say 电脑管家, never 应用宝).
	pcAcc, err := app.DB().UpsertAccount(ctx, "oTestPCMgr123", "dummy-buf-pc", &nick, &nick, nil, nil, map[string]any{"provider": "pcmgr"}, &status)
	if err != nil {
		t.Fatalf("UpsertAccount(pcmgr) error = %v", err)
	}
	rescanSum, rescanHTML, _ := app.buildRescanMessage(pcAcc, "")
	if !strings.Contains(rescanSum, "电脑管家") || strings.Contains(rescanSum, "应用宝") || strings.Contains(rescanHTML, "应用宝") {
		t.Fatalf("pcmgr rescan message must reflect 电脑管家 instead of 应用宝: sum=%q html=%s", rescanSum, rescanHTML)
	}
	_, pcWelcomeHTML, _ := app.buildBindWelcomeMessage(pcAcc)
	if !strings.Contains(pcWelcomeHTML, "电脑管家") || strings.Contains(pcWelcomeHTML, "应用宝") {
		t.Fatalf("pcmgr welcome message must reflect 电脑管家 instead of 应用宝: html=%s", pcWelcomeHTML)
	}
	renewSum, renewHTML, _ := app.buildRenewalFailureMessage(pcAcc, time.Now().Add(-35*time.Minute), nil)
	if !strings.Contains(renewSum, "电脑管家") || strings.Contains(renewSum, "应用宝") || strings.Contains(renewHTML, "应用宝") {
		t.Fatalf("pcmgr renewal warning must reflect 电脑管家 instead of 应用宝: sum=%q html=%s", renewSum, renewHTML)
	}

	// Immediate duplicate call must hit 3h cooldown without re-sending.
	dupReq := httptest.NewRequest(http.MethodPost, "/api/wx/notify", bytes.NewReader(notifyBody))
	dupReq.Header.Set("Authorization", "Bearer secret-api-token")
	dupRec := httptest.NewRecorder()
	handler.ServeHTTP(dupRec, dupReq)
	if !strings.Contains(dupRec.Body.String(), `"cooldown"`) {
		t.Fatalf("expected cooldown on duplicate risk push, got: %s", dupRec.Body.String())
	}
}
