package httpapi

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"yyb_go/internal/store"
)

func TestWechatMPSignatureAndAESRoundTrip(t *testing.T) {
	token := "my_secret_mp_token_123"
	aesKey := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" // 43 chars
	ts := "1766200000"
	nonce := "987654321"
	appID := "wx1234567890abcdef"

	sig := computeWechatSHA1(token, ts, nonce)
	if !verifyWechatSignature(token, sig, ts, nonce) {
		t.Fatalf("expected valid WeChat signature")
	}
	if verifyWechatSignature(token, "deadbeef", ts, nonce) {
		t.Fatalf("expected invalid WeChat signature to be rejected")
	}

	plain := buildWechatTextReplyXML("oUser123", "gh_3ds", "测试消息]]>防注入")
	encXML, err := encryptWechatAES(aesKey, token, appID, plain, ts, nonce)
	if err != nil {
		t.Fatalf("encryptWechatAES failed: %v", err)
	}
	var env struct {
		Encrypt      string `xml:"Encrypt"`
		MsgSignature string `xml:"MsgSignature"`
	}
	if err := xml.Unmarshal(encXML, &env); err != nil {
		t.Fatalf("unmarshal encrypted XML failed: %v", err)
	}
	if !verifyWechatMsgSignature(token, env.MsgSignature, ts, nonce, env.Encrypt) {
		t.Fatalf("expected valid MsgSignature")
	}
	decPlain, decAppID, err := decryptWechatAES(aesKey, env.Encrypt)
	if err != nil {
		t.Fatalf("decryptWechatAES failed: %v", err)
	}
	if decAppID != appID {
		t.Fatalf("appID mismatch: got %q want %q", decAppID, appID)
	}
	if string(decPlain) != string(plain) {
		t.Fatalf("decrypted XML mismatch: got %q want %q", string(decPlain), string(plain))
	}
}

func TestWxMpProxyTransparentForwardAndUnsubscribeRestore(t *testing.T) {
	var upstreamForwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		upstreamForwarded = append(upstreamForwarded, r.Method+":"+r.URL.RawQuery+":"+string(body))
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(r.URL.Query().Get("echostr")))
			return
		}
		_, _ = w.Write([]byte("<xml><Content><![CDATA[sillygirl_movie_reply]]></Content></xml>"))
	}))
	defer upstream.Close()

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	statusAlive := "alive"
	acc, err := db.UpsertAccount(ctx, "oYYBAcc1", "buf1", nil, nil, nil, nil, nil, &statusAlive)
	if err != nil {
		t.Fatalf("upsert account: %v", err)
	}
	if err := db.SetUserScriptPrefs(ctx, acc.ID, map[string]bool{"fzqd": true, "sfsy": true}); err != nil {
		t.Fatalf("set script prefs: %v", err)
	}

	token := "mp_token_test"
	app := &App{
		cfg: Config{
			WxGzhName:       "3DS电影",
			WxMpUpstreamURL: upstream.URL + "/wxmp",
			WxMpToken:       token,
			WxBindTTLDays:   0,
		},
		db: db,
	}

	ts := "1766200100"
	nonce := "112233"
	sig := computeWechatSHA1(token, ts, nonce)

	// 1. GET echostr forwards cleanly to SillyGirl
	reqGet := httptest.NewRequest(http.MethodGet, "/api/wx/mp-proxy?signature="+sig+"&timestamp="+ts+"&nonce="+nonce+"&echostr=hello_wx", nil)
	recGet := httptest.NewRecorder()
	app.handleWxMpProxy(recGet, reqGet)
	if recGet.Code != http.StatusOK || recGet.Body.String() != "hello_wx" {
		t.Fatalf("unexpected GET echostr response: %d %q", recGet.Code, recGet.Body.String())
	}

	// 2. User binds directly via text message "yyb 绑定 <6位码>"
	code, err := db.CreateBindCode(ctx, acc.ID)
	if err != nil {
		t.Fatalf("create bind code: %v", err)
	}
	bindXML := "<xml><ToUserName><![CDATA[gh_3ds]]></ToUserName><FromUserName><![CDATA[oFan_001]]></FromUserName><CreateTime>1766200101</CreateTime><MsgType><![CDATA[text]]></MsgType><Content><![CDATA[yyb 绑定 " + code + "]]></Content></xml>"
	reqBind := httptest.NewRequest(http.MethodPost, "/api/wx/mp-proxy?signature="+sig+"&timestamp="+ts+"&nonce="+nonce, strings.NewReader(bindXML))
	recBind := httptest.NewRecorder()
	app.handleWxMpProxy(recBind, reqBind)
	if recBind.Code != http.StatusOK || !strings.Contains(recBind.Body.String(), "绑定成功") {
		t.Fatalf("expected direct bind reply, got %d %q", recBind.Code, recBind.Body.String())
	}

	eligible, _ := db.ListEligibleAccountsForScript(ctx, "fzqd", 0)
	if len(eligible) != 1 {
		t.Fatalf("expected 1 eligible account after bind, got %d", len(eligible))
	}

	// 3. Regular movie query forwards untouched to SillyGirl
	movieXML := "<xml><ToUserName><![CDATA[gh_3ds]]></ToUserName><FromUserName><![CDATA[oFan_001]]></FromUserName><CreateTime>1766200102</CreateTime><MsgType><![CDATA[text]]></MsgType><Content><![CDATA[阿凡达]]></Content></xml>"
	reqMovie := httptest.NewRequest(http.MethodPost, "/api/wx/mp-proxy?signature="+sig+"&timestamp="+ts+"&nonce="+nonce, strings.NewReader(movieXML))
	recMovie := httptest.NewRecorder()
	app.handleWxMpProxy(recMovie, reqMovie)
	if !strings.Contains(recMovie.Body.String(), "sillygirl_movie_reply") {
		t.Fatalf("expected transparent forward to SillyGirl, got %q", recMovie.Body.String())
	}

	// 4. Forged unsubscribe with bad signature MUST be rejected (403) without pausing user!
	unsubXML := "<xml><ToUserName><![CDATA[gh_3ds]]></ToUserName><FromUserName><![CDATA[oFan_001]]></FromUserName><CreateTime>1766200103</CreateTime><MsgType><![CDATA[event]]></MsgType><Event><![CDATA[unsubscribe]]></Event></xml>"
	reqForged := httptest.NewRequest(http.MethodPost, "/api/wx/mp-proxy?signature=badbad&timestamp="+ts+"&nonce="+nonce, strings.NewReader(unsubXML))
	recForged := httptest.NewRecorder()
	app.handleWxMpProxy(recForged, reqForged)
	if recForged.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on forged signature, got %d", recForged.Code)
	}
	eligible, _ = db.ListEligibleAccountsForScript(ctx, "fzqd", 0)
	if len(eligible) != 1 {
		t.Fatalf("forged unsubscribe must not affect eligible accounts")
	}

	// 5. Authentic Event=unsubscribe immediately pauses user's scripts while preserving prefs!
	reqUnsub := httptest.NewRequest(http.MethodPost, "/api/wx/mp-proxy?signature="+sig+"&timestamp="+ts+"&nonce="+nonce, strings.NewReader(unsubXML))
	recUnsub := httptest.NewRecorder()
	app.handleWxMpProxy(recUnsub, reqUnsub)
	eligible, _ = db.ListEligibleAccountsForScript(ctx, "fzqd", 0)
	if len(eligible) != 0 {
		t.Fatalf("expected 0 eligible accounts after real unsubscribe, got %d", len(eligible))
	}
	info, _ := db.GetGzhBindingInfo(ctx, acc.ID, 0)
	if !info.Unsubscribed || info.Active {
		t.Fatalf("expected Unsubscribed=true Active=false, got %+v", info)
	}

	// 6. Authentic Event=subscribe automatically restores the user's preserved scripts!
	subXML := "<xml><ToUserName><![CDATA[gh_3ds]]></ToUserName><FromUserName><![CDATA[oFan_001]]></FromUserName><CreateTime>1766200105</CreateTime><MsgType><![CDATA[event]]></MsgType><Event><![CDATA[subscribe]]></Event></xml>"
	reqSub := httptest.NewRequest(http.MethodPost, "/api/wx/mp-proxy?signature="+sig+"&timestamp="+ts+"&nonce="+nonce, strings.NewReader(subXML))
	recSub := httptest.NewRecorder()
	app.handleWxMpProxy(recSub, reqSub)
	eligible, _ = db.ListEligibleAccountsForScript(ctx, "fzqd", 0)
	if len(eligible) != 1 {
		t.Fatalf("expected 1 eligible account auto-restored on re-subscribe, got %d", len(eligible))
	}
}

func TestSelfDeleteRequiresConfirmAndCascades(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	statusAlive := "alive"
	acc, err := db.UpsertAccount(ctx, "oSelfDel1", "buf1", nil, nil, nil, nil, nil, &statusAlive)
	if err != nil {
		t.Fatalf("upsert account: %v", err)
	}
	tok, err := db.CreateUserSession(ctx, acc.ID, 3600)
	if err != nil {
		t.Fatalf("create user session: %v", err)
	}
	if err := db.SetUserScriptPrefs(ctx, acc.ID, map[string]bool{"fzqd": true}); err != nil {
		t.Fatalf("set script prefs: %v", err)
	}
	if _, err := db.UpsertWxPusherBinding(ctx, acc.ID, "UID_testselfdelete12345", "manual"); err != nil {
		t.Fatalf("upsert wxpusher: %v", err)
	}

	app := &App{
		db:                     db,
		rejectedAccountDevices: map[int64]string{},
		ualFailUntil:           map[int64]time.Time{},
		wxpSessions:            map[int64]*wxPusherQRSession{},
		wxpLastTest:            map[int64]time.Time{},
	}

	// 1. Missing/wrong confirm phrase must fail with 400 and keep account intact
	reqBad := httptest.NewRequest(http.MethodPost, "/api/my/delete", strings.NewReader(`{"confirm":"随便填"}`))
	reqBad.AddCookie(&http.Cookie{Name: "yyb_user", Value: tok})
	recBad := httptest.NewRecorder()
	app.handleMyDelete(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong confirm phrase, got %d", recBad.Code)
	}
	if _, err := db.GetAccount(ctx, acc.ID); err != nil {
		t.Fatalf("account should still exist after rejected delete: %v", err)
	}

	// 2. Valid confirm phrase deletes account & cascades all child tables and clears cookie
	reqOK := httptest.NewRequest(http.MethodPost, "/api/my/delete", strings.NewReader(`{"confirm":"确认删除"}`))
	reqOK.AddCookie(&http.Cookie{Name: "yyb_user", Value: tok})
	recOK := httptest.NewRecorder()
	app.handleMyDelete(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid self-delete, got %d %s", recOK.Code, recOK.Body.String())
	}
	if _, err := db.GetAccount(ctx, acc.ID); err == nil {
		t.Fatalf("expected account to be deleted")
	}
	if prefs, _ := db.GetUserScriptPrefs(ctx, acc.ID); len(prefs) != 0 {
		t.Fatalf("expected user_script_prefs to cascade delete, got %+v", prefs)
	}
	if _, err := db.GetWxPusherBinding(ctx, acc.ID); err == nil {
		t.Fatalf("expected wxpusher_bindings to cascade delete")
	}
}

func TestLxxfMainAccountLockedLast(t *testing.T) {
	accounts := []store.WechatAccount{
		{ID: 101, OpenID: "oTestMain_001"},
		{ID: 102, OpenID: "oScout_01"},
		{ID: 103, OpenID: "oScout_02"},
	}

	// 1. Empty env leaves default DB order untouched (no hardcoded OpenID in source)
	defFirst, defLast := partitionAccountsForScript("lxxf", "", accounts)
	if len(defFirst) != 3 || len(defLast) != 0 {
		t.Fatalf("expected empty main ref to keep all accounts in firstPhase, got first=%d last=%d", len(defFirst), len(defLast))
	}

	// 2. Configured YYB_LXXF_MAIN_REF / LXXF_MAIN_REF locks target account strictly into lastPhase
	first, last := partitionAccountsForScript("lxxf", "oTestMain_001", accounts)
	if len(first) != 2 || first[0].OpenID != "oScout_01" || first[1].OpenID != "oScout_02" {
		t.Fatalf("expected 2 scout accounts in firstPhase, got %+v", first)
	}
	if len(last) != 1 || last[0].OpenID != "oTestMain_001" {
		t.Fatalf("expected main account locked in lastPhase, got %+v", last)
	}

	// 3. When only main account is eligible (no scouts), it executes immediately in firstPhase
	soloFirst, soloLast := partitionAccountsForScript("lxxf", "oTestMain_001", accounts[:1])
	if len(soloFirst) != 1 || soloFirst[0].OpenID != "oTestMain_001" || len(soloLast) != 0 {
		t.Fatalf("expected solo main account to run immediately without empty phase, got first=%+v last=%+v", soloFirst, soloLast)
	}

	// 4. Other scripts are unaffected even when main ref is configured
	otherFirst, otherLast := partitionAccountsForScript("fzqd", "oTestMain_001", accounts)
	if len(otherFirst) != 3 || len(otherLast) != 0 {
		t.Fatalf("expected non-lxxf scripts untouched, got first=%d last=%d", len(otherFirst), len(otherLast))
	}
}

func TestShareMetadataAndRootIcons(t *testing.T) {
	app := &App{
		cfg: Config{
			WebDomain: "https://yyb.example.test",
		},
		resources: resources{
			Templates: "../../resource/templates",
			Static:    "../../resource/static",
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `content="https://yyb.example.test/static/share-icon.jpg"`) {
		t.Fatalf("expected absolute og:image URL in scan.html, got snippet: %s", body[:min(len(body), 1200)])
	}
	if strings.Contains(body, "{{PUBLIC_ORIGIN}}") {
		t.Fatalf("placeholder {{PUBLIC_ORIGIN}} must be fully replaced")
	}

	// Verify HEAD / works for iOS Safari / WeChat crawlers
	headReq := httptest.NewRequest(http.MethodHead, "/", nil)
	headRec := httptest.NewRecorder()
	app.handleIndex(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD / expected 200 empty body, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// Verify root favicon & apple-touch-icon handlers return 200
	for _, tc := range []struct {
		file string
		mime string
	}{
		{"favicon.ico", "image/x-icon"},
		{"apple-touch-icon.png", "image/png"},
		{"site.webmanifest", "application/manifest+json"},
	} {
		icReq := httptest.NewRequest(http.MethodGet, "/"+tc.file, nil)
		icRec := httptest.NewRecorder()
		app.serveStaticIcon(tc.file, tc.mime)(icRec, icReq)
		if icRec.Code != http.StatusOK || icRec.Body.Len() == 0 {
			t.Fatalf("GET /%s expected 200 non-empty, got %d len=%d", tc.file, icRec.Code, icRec.Body.Len())
		}
	}
}

func TestSiteNoticeCRUDAndAutoHide(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	app := &App{db: db}

	// 1. Default unset -> public API returns active=false
	rec0 := httptest.NewRecorder()
	app.handleSiteNotice(rec0, httptest.NewRequest(http.MethodGet, "/api/site-notice", nil))
	if rec0.Code != http.StatusOK || !strings.Contains(rec0.Body.String(), `"active":false`) {
		t.Fatalf("expected active=false initially, got %d %s", rec0.Code, rec0.Body.String())
	}

	// 2. Enabled=true with blank content -> auto-hidden (active=false)
	recBlank := httptest.NewRecorder()
	app.handleAdminNotice(recBlank, httptest.NewRequest(http.MethodPut, "/api/admin/notice", strings.NewReader(`{"enabled":true,"level":"warn","title":"公告","content":"   \n  "}`)))
	if recBlank.Code != http.StatusOK || !strings.Contains(recBlank.Body.String(), `"active":false`) {
		t.Fatalf("expected active=false when content empty, got %d %s", recBlank.Code, recBlank.Body.String())
	}

	// 3. Enabled=false with draft content -> hidden on public API (no draft leak), visible on admin API
	recDraft := httptest.NewRecorder()
	app.handleAdminNotice(recDraft, httptest.NewRequest(http.MethodPut, "/api/admin/notice", strings.NewReader(`{"enabled":false,"level":"danger","title":"内部草稿","content":"尚未发布的通知"}`)))
	if recDraft.Code != http.StatusOK || !strings.Contains(recDraft.Body.String(), `"active":false`) {
		t.Fatalf("expected active=false when disabled, got %d %s", recDraft.Code, recDraft.Body.String())
	}
	recPubHidden := httptest.NewRecorder()
	app.handleSiteNotice(recPubHidden, httptest.NewRequest(http.MethodGet, "/api/site-notice", nil))
	if strings.Contains(recPubHidden.Body.String(), "尚未发布的通知") || !strings.Contains(recPubHidden.Body.String(), `"active":false`) {
		t.Fatalf("disabled draft must stay hidden on public API, got %s", recPubHidden.Body.String())
	}
	recAdminDraft := httptest.NewRecorder()
	app.handleAdminNotice(recAdminDraft, httptest.NewRequest(http.MethodGet, "/api/admin/notice", nil))
	if !strings.Contains(recAdminDraft.Body.String(), "尚未发布的通知") {
		t.Fatalf("admin GET must preserve disabled draft, got %s", recAdminDraft.Body.String())
	}

	// 4. Enabled=true with valid content -> active=true on public API
	recActive := httptest.NewRecorder()
	app.handleAdminNotice(recActive, httptest.NewRequest(http.MethodPut, "/api/admin/notice", strings.NewReader(`{"enabled":true,"level":"warn","title":"系统维护","content":"今晚 23:00 升级维护 10 分钟"}`)))
	if recActive.Code != http.StatusOK || !strings.Contains(recActive.Body.String(), `"active":true`) {
		t.Fatalf("expected active=true after enable, got %d %s", recActive.Code, recActive.Body.String())
	}
	recPubShow := httptest.NewRecorder()
	app.handleSiteNotice(recPubShow, httptest.NewRequest(http.MethodGet, "/api/site-notice", nil))
	if !strings.Contains(recPubShow.Body.String(), `"active":true`) || !strings.Contains(recPubShow.Body.String(), "今晚 23:00 升级维护 10 分钟") {
		t.Fatalf("expected public API to return active notice, got %s", recPubShow.Body.String())
	}
}

func TestUncheckScriptClearsRunLogsPerAccount(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	alive := "alive"
	accA, err := db.UpsertAccount(ctx, "oLogClearA", "bufA", nil, nil, nil, nil, nil, &alive)
	if err != nil {
		t.Fatalf("upsert A: %v", err)
	}
	accB, err := db.UpsertAccount(ctx, "oLogClearB", "bufB", nil, nil, nil, nil, nil, &alive)
	if err != nil {
		t.Fatalf("upsert B: %v", err)
	}

	// Enable fzqd + txbbs for A and txbbs for B, and insert run logs for each.
	_ = db.SetUserScriptPrefs(ctx, accA.ID, map[string]bool{"fzqd": true, "txbbs": true})
	_ = db.SetUserScriptPrefs(ctx, accB.ID, map[string]bool{"txbbs": true})
	now := time.Now().Unix()
	_ = db.RecordScriptRunLog(ctx, store.ScriptRunLog{WechatAccountID: accA.ID, ScriptKey: "fzqd", Status: "ok", Summary: "A fzqd ok", StartedAt: now, FinishedAt: now})
	_ = db.RecordScriptRunLog(ctx, store.ScriptRunLog{WechatAccountID: accA.ID, ScriptKey: "txbbs", Status: "error", Summary: "A txbbs err", StartedAt: now, FinishedAt: now})
	_ = db.RecordScriptRunLog(ctx, store.ScriptRunLog{WechatAccountID: accB.ID, ScriptKey: "txbbs", Status: "ok", Summary: "B txbbs ok", StartedAt: now, FinishedAt: now})

	// User A unchecks txbbs while keeping fzqd enabled.
	cleared, err := db.SetUserScriptPrefsWithStats(ctx, accA.ID, map[string]bool{"fzqd": true, "txbbs": false})
	if err != nil {
		t.Fatalf("SetUserScriptPrefsWithStats: %v", err)
	}
	if cleared != 1 {
		t.Fatalf("expected 1 cleared log for A's txbbs, got %d", cleared)
	}

	runsA, _ := db.GetLatestScriptRunsForAccount(ctx, accA.ID)
	if _, exists := runsA["txbbs"]; exists {
		t.Fatalf("expected A's txbbs run log to be deleted")
	}
	if _, exists := runsA["fzqd"]; !exists {
		t.Fatalf("expected A's fzqd run log to remain intact")
	}
	runsB, _ := db.GetLatestScriptRunsForAccount(ctx, accB.ID)
	if _, exists := runsB["txbbs"]; !exists {
		t.Fatalf("expected B's txbbs run log to remain untouched")
	}
	unpushed, _ := db.ListUnpushedScriptRunLogs(ctx)
	for _, r := range unpushed {
		if r.WechatAccountID == accA.ID && r.ScriptKey == "txbbs" {
			t.Fatalf("unchecked script log must not stay in unpushed digest queue")
		}
	}
}
