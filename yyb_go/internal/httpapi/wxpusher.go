package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
)

const (
	wxPusherDefaultBaseURL     = "https://wxpusher.zjiecode.com"
	wxPusherDownloadURL        = "https://wxpusher.zjiecode.com/download/"
	wxPusherQRValidSeconds     = 1800 // 30 minutes
	wxPusherMinPollInterval    = 11 * time.Second
	wxPusherAlertCooldownSec   = 3 * 3600 // 3 hours anti-spam per event type
	wxPusherTestMinIntervalSec = 15       // 15 seconds anti-spam on manual test button
)

type wxPusherQRSession struct {
	Code         string    `json:"code"`
	ImageURL     string    `json:"image_url"`
	ShortURL     string    `json:"short_url,omitempty"`
	Link         string    `json:"link,omitempty"`
	Extra        string    `json:"-"`
	ExpiresAt    int64     `json:"expires_at"`
	LastPolledAt time.Time `json:"-"`
}

type wxPusherCreateQRData struct {
	Code      string `json:"code"`
	URL       string `json:"url"`
	ShortURL  string `json:"shortUrl"`
	Link      string `json:"link"`
	Extra     string `json:"extra"`
	Expires   int64  `json:"expires"`
	ValidTime int64  `json:"validTime"`
}

type wxPusherEnvelope struct {
	Code    int             `json:"code"`
	Msg     string          `json:"msg"`
	Data    json.RawMessage `json:"data"`
	Success bool            `json:"success"`
}

type wxPusherSendItem struct {
	UID              string `json:"uid"`
	MessageContentID int64  `json:"messageContentId"`
	Code             int    `json:"code"`
	Status           string `json:"status"`
}

func (a *App) wxPusherConfigured() bool {
	return strings.TrimSpace(a.cfg.WxPusherAppToken) != ""
}

func (a *App) wxPusherBaseURL() string {
	base := strings.TrimRight(strings.TrimSpace(a.cfg.WxPusherBaseURL), "/")
	if base == "" {
		return wxPusherDefaultBaseURL
	}
	return base
}

func (a *App) wxPusherAppName() string {
	name := strings.TrimSpace(a.cfg.WxPusherAppName)
	if name == "" {
		return "消息推送通知"
	}
	return name
}

func scanChannelLabels(ch string) (fullName, shortName string) {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "pcmgr":
		return "腾讯电脑管家", "电脑管家"
	case "gameassist":
		return "腾讯手游助手", "手游助手"
	case "qbbrowser":
		return "QQ浏览器", "QQ浏览器"
	default:
		return "腾讯应用宝", "应用宝"
	}
}

func (a *App) publicWebURL(path string) string {
	domain := strings.TrimRight(strings.TrimSpace(a.cfg.WebDomain), "/")
	if domain == "" {
		return ""
	}
	if !strings.HasPrefix(domain, "http://") && !strings.HasPrefix(domain, "https://") {
		domain = "https://" + domain
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return domain + path
}

// signWxPusherExtra creates a signed extra payload "{accountID}.{exp}.{sig16}"
// matching WxPusher's official anti-forgery specification (<= 64 chars).
func (a *App) signWxPusherExtra(accountID int64, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	payload := strconv.FormatInt(accountID, 10) + "." + strconv.FormatInt(exp, 10)
	sig := a.computeWxPusherSig(payload)
	return payload + "." + sig
}

func (a *App) verifyWxPusherExtra(extra string) (int64, bool) {
	parts := strings.Split(strings.TrimSpace(extra), ".")
	if len(parts) != 3 {
		return 0, false
	}
	accID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || accID <= 0 {
		return 0, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return 0, false
	}
	expected := a.computeWxPusherSig(parts[0] + "." + parts[1])
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return 0, false
	}
	return accID, true
}

func (a *App) computeWxPusherSig(payload string) string {
	secret := a.wxpSecret
	if secret == "" {
		secret = "yyb-wxpusher-fallback-secret"
	}
	mac := hmac.New(sha256.New, []byte("wxpusher-extra:"+secret))
	_, _ = mac.Write([]byte(payload))
	enc := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if len(enc) > 16 {
		return enc[:16]
	}
	return enc
}

func isValidWxPusherUID(uid string) bool {
	uid = strings.TrimSpace(uid)
	if !strings.HasPrefix(uid, "UID_") || len(uid) < 12 || len(uid) > 96 {
		return false
	}
	for _, r := range uid[4:] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func maskDisplayName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if decoded, err := url.QueryUnescape(s); err == nil && strings.TrimSpace(decoded) != "" {
		s = strings.TrimSpace(decoded)
	}
	runes := []rune(s)
	if len(runes) == 0 {
		return ""
	}
	starCount := len(runes) - 1
	if starCount < 1 {
		starCount = 1
	} else if starCount > 5 {
		starCount = 5
	}
	return string(runes[0]) + strings.Repeat("*", starCount)
}

// ── WxPusher 服务端 HTTP 调用 ──────────────────────────────────────

func (a *App) createWxPusherQR(ctx context.Context, accountID int64) (*wxPusherQRSession, error) {
	if !a.wxPusherConfigured() {
		return nil, errors.New("管理员尚未配置 WXPUSHER_APP_TOKEN")
	}
	extra := a.signWxPusherExtra(accountID, time.Duration(wxPusherQRValidSeconds+600)*time.Second)
	reqPayload := map[string]any{
		"appToken":  strings.TrimSpace(a.cfg.WxPusherAppToken),
		"extra":     extra,
		"validTime": wxPusherQRValidSeconds,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, a.wxPusherBaseURL()+"/api/fun/create/qrcode", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("连接 WxPusher 失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	var env wxPusherEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("解析 WxPusher 响应失败: %w", err)
	}
	if env.Code != 1000 {
		return nil, fmt.Errorf("WxPusher 创建二维码失败(code=%d): %s", env.Code, env.Msg)
	}
	var data wxPusherCreateQRData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return nil, fmt.Errorf("解析二维码数据失败: %w", err)
	}
	imgURL := strings.TrimSpace(data.URL)
	if imgURL == "" {
		imgURL = strings.TrimSpace(data.ShortURL)
	}
	if data.Code == "" && imgURL == "" && data.Link == "" {
		return nil, errors.New("WxPusher 未返回有效二维码地址")
	}
	now := time.Now().Unix()
	expiresAt := now + wxPusherQRValidSeconds
	if data.Expires > 1_000_000_000_000 {
		expiresAt = data.Expires / 1000
	} else if data.Expires > now {
		expiresAt = data.Expires
	}
	sess := &wxPusherQRSession{
		Code:      strings.TrimSpace(data.Code),
		ImageURL:  imgURL,
		ShortURL:  strings.TrimSpace(data.ShortURL),
		Link:      strings.TrimSpace(data.Link),
		Extra:     extra,
		ExpiresAt: expiresAt,
	}
	a.mu.Lock()
	a.wxpSessions[accountID] = sess
	a.mu.Unlock()
	return sess, nil
}

// pollWxPusherScanUID queries WxPusher GET /api/fun/scan-qrcode-uid while strictly
// enforcing WxPusher's >=10s minimum polling interval per QR session on the server.
func (a *App) pollWxPusherScanUID(ctx context.Context, accountID int64) (string, error) {
	if !a.wxPusherConfigured() {
		return "", nil
	}
	now := time.Now()
	a.mu.Lock()
	sess := a.wxpSessions[accountID]
	if sess == nil || sess.Code == "" || sess.ExpiresAt <= now.Unix() {
		if sess != nil && sess.ExpiresAt <= now.Unix() {
			delete(a.wxpSessions, accountID)
		}
		a.mu.Unlock()
		return "", nil
	}
	if !sess.LastPolledAt.IsZero() && now.Sub(sess.LastPolledAt) < wxPusherMinPollInterval {
		a.mu.Unlock()
		return "", nil
	}
	code := sess.Code
	sess.LastPolledAt = now
	a.mu.Unlock()

	q := url.Values{}
	q.Set("code", code)
	q.Set("appToken", strings.TrimSpace(a.cfg.WxPusherAppToken))

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, a.wxPusherBaseURL()+"/api/fun/scan-qrcode-uid?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	var env wxPusherEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", err
	}
	if env.Code != 1000 || len(env.Data) == 0 || string(env.Data) == "null" {
		return "", nil
	}
	var uidStr string
	if err := json.Unmarshal(env.Data, &uidStr); err == nil {
		uidStr = strings.TrimSpace(uidStr)
		if isValidWxPusherUID(uidStr) {
			return uidStr, nil
		}
	}
	var uidObj struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal(env.Data, &uidObj); err == nil {
		uid := strings.TrimSpace(uidObj.UID)
		if isValidWxPusherUID(uid) {
			return uid, nil
		}
	}
	return "", nil
}

// sendWxPusherMessage sends an iframe-upgrade-compliant HTML message (contentType=2)
// to one or more WxPusher UIDs, passing targetURL in the top-level "url" field so
// users with direct-link opening enabled jump immediately while detail-page users
// get a self-contained, scoped responsive card.
func (a *App) sendWxPusherMessage(ctx context.Context, uids []string, summary, htmlContent, targetURL string) error {
	if !a.wxPusherConfigured() {
		return errors.New("管理员尚未配置 WXPUSHER_APP_TOKEN")
	}
	var cleanUIDs []string
	seen := map[string]bool{}
	for _, u := range uids {
		u = strings.TrimSpace(u)
		if isValidWxPusherUID(u) && !seen[u] {
			seen[u] = true
			cleanUIDs = append(cleanUIDs, u)
		}
	}
	if len(cleanUIDs) == 0 {
		return errors.New("没有有效的 WxPusher UID")
	}
	summaryRunes := []rune(strings.TrimSpace(summary))
	if len(summaryRunes) > 96 {
		summary = string(summaryRunes[:96])
	}
	payload := map[string]any{
		"appToken":      strings.TrimSpace(a.cfg.WxPusherAppToken),
		"content":       htmlContent,
		"summary":       summary,
		"contentType":   2, // HTML 正文片段（兼容 iframe=true 的详情页展示）
		"uids":          cleanUIDs,
		"verifyPayType": 0,
	}
	targetURL = strings.TrimSpace(targetURL)
	if (strings.HasPrefix(targetURL, "https://") || strings.HasPrefix(targetURL, "http://")) && len(targetURL) <= 1000 {
		payload["url"] = targetURL
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, a.wxPusherBaseURL()+"/api/send/message", bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("发送 WxPusher 消息失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return err
	}
	var env wxPusherEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("解析 WxPusher 发送结果失败: %w", err)
	}
	if env.Code != 1000 {
		return fmt.Errorf("WxPusher 拒绝发送(code=%d): %s", env.Code, env.Msg)
	}
	var items []wxPusherSendItem
	if err := json.Unmarshal(env.Data, &items); err == nil && len(items) > 0 {
		if items[0].Code != 1000 {
			return fmt.Errorf("WxPusher 目标投递异常(code=%d): %s", items[0].Code, items[0].Status)
		}
	}
	return nil
}

// ── iframe 隔离的 HTML 消息构造 ──────────────────
// Rules per https://wxpusher.zjiecode.com/docs/message-detail-upgrade.html:
//   1. Body inner fragment only (no <html>/<head>/<body>/<meta refresh>/<script>).
//   2. All styles strictly scoped to elements inside .yyb-wxp-card; responsive width.
//   3. Target URL passed via top-level API "url" field AND rendered as an explicit
//      clickable button + <copy> button inside the正文 iframe.

func buildWxPusherCardHTML(badgeBg, badgeBorder, badgeColor, badgeText, title string, rows [][2]string, note, actionLabel, actionURL string) string {
	var b strings.Builder
	b.WriteString(`<style>.yyb-wxp-card{color-scheme:light dark}@media (prefers-color-scheme:dark){.yyb-wxp-card{background:rgba(255,255,255,0.05)!important;border-color:rgba(255,255,255,0.14)!important;color:#e5e7eb!important}.yyb-wxp-box{background:rgba(255,255,255,0.06)!important;border-color:rgba(255,255,255,0.12)!important}.yyb-wxp-copy{background:rgba(255,255,255,0.1)!important;border-color:rgba(255,255,255,0.18)!important;color:#e5e7eb!important}}</style>`)
	b.WriteString(`<div class="yyb-wxp-card" style="box-sizing:border-box;max-width:100%;margin:0 auto;padding:18px 16px;border-radius:12px;border:1px solid rgba(127,127,127,0.22);background:rgba(127,127,127,0.05);color:inherit;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;line-height:1.65;font-size:14px;">`)
	b.WriteString(`<div style="margin-bottom:10px;"><span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:` + badgeBg + `;border:1px solid ` + badgeBorder + `;color:` + badgeColor + `;">` + html.EscapeString(badgeText) + `</span></div>`)
	b.WriteString(`<div style="font-size:17px;font-weight:700;margin-bottom:12px;">` + html.EscapeString(title) + `</div>`)
	if len(rows) > 0 {
		b.WriteString(`<div class="yyb-wxp-box" style="background:rgba(127,127,127,0.08);border:1px solid rgba(127,127,127,0.15);border-radius:8px;padding:10px 12px;margin-bottom:14px;">`)
		for _, r := range rows {
			if r[1] == "" {
				continue
			}
			b.WriteString(`<div style="margin:4px 0;word-break:break-all;"><span style="opacity:0.7;">` + html.EscapeString(r[0]) + `：</span><strong>` + html.EscapeString(r[1]) + `</strong></div>`)
		}
		b.WriteString(`</div>`)
	}
	if note != "" {
		b.WriteString(`<div style="opacity:0.9;margin-bottom:12px;word-break:break-word;">` + html.EscapeString(note) + `</div>`)
	}
	if actionURL != "" {
		escURL := html.EscapeString(actionURL)
		if actionLabel == "" {
			actionLabel = "立即打开处理"
		}
		b.WriteString(`<div style="margin:14px 0 10px;"><a href="` + escURL + `" target="_blank" rel="noopener noreferrer" style="display:block;box-sizing:border-box;width:100%;text-align:center;padding:11px 16px;border-radius:8px;background:#2563eb;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;">` + html.EscapeString(actionLabel) + `</a></div>`)
		b.WriteString(`<div style="margin-bottom:10px;text-align:center;"><copy class="yyb-wxp-copy" data-clipboard-text="` + escURL + `" style="display:inline-block;padding:6px 14px;border-radius:6px;background:rgba(127,127,127,0.12);border:1px solid rgba(127,127,127,0.22);color:inherit;font-size:12px;cursor:pointer;">📋 复制链接地址</copy></div>`)
		b.WriteString(`<div class="yyb-wxp-box" style="font-size:12px;opacity:0.75;word-break:break-all;background:rgba(127,127,127,0.07);border:1px solid rgba(127,127,127,0.14);padding:8px 10px;border-radius:6px;">链接：` + escURL + `</div>`)
		b.WriteString(`<div style="margin-top:12px;padding-top:10px;border-top:1px solid rgba(127,127,127,0.16);font-size:12px;opacity:0.62;">小贴士：在 WxPusher App「我的 → 通用 → 通知点击设置」中选择「原文链接」，点击系统通知即可一步直达目标页面。</div>`)
	}
	b.WriteString(`</div>`)
	return b.String()
}

func (a *App) buildBindWelcomeMessage(acc *store.WechatAccount) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	fullName, shortName := scanChannelLabels(acc.ScanChannel())
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	summary = "✅ 账号通知绑定成功"
	htmlBody = buildWxPusherCardHTML(
		"rgba(16,185,129,0.15)", "rgba(16,185,129,0.35)", "#10b981", "绑定成功",
		"WxPusher 消息提醒已开启",
		[][2]string{
			{"绑定微信", wxMasked},
			{"授权渠道", fullName},
			{"绑定时间", nowStr},
		},
		fmt.Sprintf("当您的账号触发「京东登录二验」或「%s授权过期需重新扫码」时，系统将第一时间向您的 WxPusher 客户端发送提醒。", shortName),
		"",
		"",
	)
	return summary, htmlBody, ""
}

func (a *App) buildJdRiskMessage(acc *store.WechatAccount, jdPin, riskURL string) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	jdMasked := maskDisplayName(jdPin)
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	summary = "【京东二验提醒】请完成安全认证以恢复自动续期"
	rows := [][2]string{
		{"微信账号", wxMasked},
	}
	if jdMasked != "" {
		rows = append(rows, [2]string{"京东账号", jdMasked})
	}
	rows = append(rows, [2]string{"触发时间", nowStr})
	htmlBody = buildWxPusherCardHTML(
		"rgba(245,158,11,0.16)", "rgba(245,158,11,0.38)", "#d97706", "需要安全认证",
		"京东登录触发二次验证",
		rows,
		"请在手机微信或常用浏览器中打开下方二验链接完成安全验证。验证通过后，后续定时任务将自动为您续期 Cookie。",
		"🔐 立即打开完成京东二验",
		riskURL,
	)
	return summary, htmlBody, riskURL
}

func (a *App) buildRescanMessage(acc *store.WechatAccount, jdPin string) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	fullName, shortName := scanChannelLabels(acc.ScanChannel())
	jdMasked := maskDisplayName(jdPin)
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	scanPath := "/scan?ref=" + url.QueryEscape(acc.OpenID) + "&channel=" + url.QueryEscape(acc.ScanChannel())
	scanURL := a.publicWebURL(scanPath)
	summary = fmt.Sprintf("【重新扫码提醒】%s微信授权已过期", shortName)
	rows := [][2]string{
		{"微信账号", wxMasked},
		{"授权渠道", fullName},
	}
	if jdMasked != "" {
		rows = append(rows, [2]string{"京东账号", jdMasked})
	}
	rows = append(rows, [2]string{"检测时间", nowStr})
	note := fmt.Sprintf("您的「%s」微信登录授权已过期，系统无法继续自动续期。请在电脑或另一块屏幕上打开扫码页面（已自动定位至%s通道），使用手机微信摄像头重新扫码授权。", fullName, shortName)
	if scanURL == "" {
		note += "（请联系管理员确认扫码地址 /scan）"
	}
	htmlBody = buildWxPusherCardHTML(
		"rgba(239,68,68,0.15)", "rgba(239,68,68,0.35)", "#ef4444", "授权已过期",
		"请重新扫码恢复自动续期",
		rows,
		note,
		"📷 打开扫码登录页面 (/scan)",
		scanURL,
	)
	return summary, htmlBody, scanURL
}

func (a *App) buildRenewalFailureMessage(acc *store.WechatAccount, since time.Time, cause error) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	fullName, shortName := scanChannelLabels(acc.ScanChannel())
	durMin := int(time.Since(since).Minutes())
	if durMin < 30 {
		durMin = 30
	}
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	myURL := a.publicWebURL("/my")
	summary = fmt.Sprintf("【续期异常提醒】%s凭据续期连续失败（授权尚未失效）", shortName)
	rows := [][2]string{
		{"微信账号", wxMasked},
		{"授权渠道", fullName},
		{"连续异常", fmt.Sprintf("已持续约 %d 分钟", durMin)},
		{"检测时间", nowStr},
	}
	note := "后台凭据续期已连续失败超过 30 分钟，系统仍在后台自动重试。请注意：收到此提醒不等于当前微信授权已失效，现有协议会话仍可正常取码；若网络波动恢复将自动解除告警，若长期未恢复或业务开始报错，请打开个人中心检查状态或重新扫码。"
	htmlBody = buildWxPusherCardHTML(
		"rgba(245,158,11,0.16)", "rgba(245,158,11,0.38)", "#d97706", "续期异常提醒",
		"后台凭据续期连续失败（授权尚未失效）",
		rows,
		note,
		"🔎 打开个人中心查看状态 (/my)",
		myURL,
	)
	return summary, htmlBody, myURL
}

// notifyAccountRenewalFailureAsync sends at most one WxPusher warning per continuous
// background renewal outage (>=30m), without touching LastScanPushAt so a genuine
// later expiry notice is never suppressed.
func (a *App) notifyAccountRenewalFailureAsync(acc *store.WechatAccount, since time.Time, cause error) {
	if acc == nil {
		return
	}
	if !a.wxPusherConfigured() {
		a.finishRenewalFailureNotify(acc.ID, since, false)
		return
	}
	accCopy := *acc
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		delivered := false
		defer func() {
			a.finishRenewalFailureNotify(accCopy.ID, since, delivered)
		}()
		binding, err := a.db.GetWxPusherBinding(ctx, accCopy.ID)
		if err != nil || binding == nil || binding.WxPusherUID == "" {
			return
		}
		if _, same := a.sameAccountAuthorization(ctx, &accCopy); !same {
			return
		}
		sum, body, target := a.buildRenewalFailureMessage(&accCopy, since, cause)
		if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, target); err != nil {
			log.Printf("[wxpusher] renewal failure warning push for account %d failed: %v", accCopy.ID, err)
			return
		}
		delivered = true
		log.Printf("[wxpusher] pushed sustained renewal failure warning to account %d (%s)", accCopy.ID, store.MaskWxPusherUID(binding.WxPusherUID))
	}()
}

// ── Account Event Dispatchers (with 3h Server-Side Deduplication) ──────

func (a *App) completeWxPusherBinding(ctx context.Context, accountID int64, uid, source string) (*store.WxPusherBinding, error) {
	prev, _ := a.db.GetWxPusherBinding(ctx, accountID)
	binding, err := a.db.UpsertWxPusherBinding(ctx, accountID, uid, source)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	delete(a.wxpSessions, accountID)
	a.mu.Unlock()

	// Send welcome message when newly bound or switched to a different UID.
	if prev == nil || prev.WxPusherUID != uid {
		if acc, accErr := a.db.GetAccount(ctx, accountID); accErr == nil && acc != nil {
			go func(account *store.WechatAccount, targetUID string) {
				pushCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				sum, body, u := a.buildBindWelcomeMessage(account)
				if err := a.sendWxPusherMessage(pushCtx, []string{targetUID}, sum, body, u); err != nil {
					log.Printf("[wxpusher] welcome push to account %d failed: %v", account.ID, err)
				}
			}(acc, uid)
		}
	}
	return binding, nil
}

func (a *App) notifyAccountJdRisk(ctx context.Context, acc *store.WechatAccount, jdPin, riskURL string, force bool) (bool, string) {
	if acc == nil || strings.TrimSpace(riskURL) == "" {
		return false, "missing account or risk_url"
	}
	if !a.wxPusherConfigured() {
		return false, "wxpusher_not_configured"
	}
	binding, err := a.db.GetWxPusherBinding(ctx, acc.ID)
	if err != nil || binding == nil || binding.WxPusherUID == "" {
		return false, "user_unbound"
	}
	now := time.Now().Unix()
	if !force && binding.LastRiskPushAt > 0 && now-binding.LastRiskPushAt < wxPusherAlertCooldownSec {
		return false, "cooldown"
	}
	sum, body, target := a.buildJdRiskMessage(acc, jdPin, riskURL)
	if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, target); err != nil {
		log.Printf("[wxpusher] risk push for account %d failed: %v", acc.ID, err)
		return false, err.Error()
	}
	_ = a.db.MarkWxPusherNotified(ctx, acc.ID, "risk", now)
	log.Printf("[wxpusher] pushed JD risk alert to account %d (%s)", acc.ID, store.MaskWxPusherUID(binding.WxPusherUID))
	return true, "ok"
}

func (a *App) notifyAccountRescanRequired(ctx context.Context, acc *store.WechatAccount, jdPin string, force bool) (bool, string) {
	if acc == nil {
		return false, "missing account"
	}
	if !a.wxPusherConfigured() {
		return false, "wxpusher_not_configured"
	}
	binding, err := a.db.GetWxPusherBinding(ctx, acc.ID)
	if err != nil || binding == nil || binding.WxPusherUID == "" {
		return false, "user_unbound"
	}
	now := time.Now().Unix()
	if !force && binding.LastScanPushAt > 0 && now-binding.LastScanPushAt < wxPusherAlertCooldownSec {
		return false, "cooldown"
	}
	sum, body, target := a.buildRescanMessage(acc, jdPin)
	if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, target); err != nil {
		log.Printf("[wxpusher] rescan push for account %d failed: %v", acc.ID, err)
		return false, err.Error()
	}
	_ = a.db.MarkWxPusherNotified(ctx, acc.ID, "rescan", now)
	log.Printf("[wxpusher] pushed rescan alert to account %d (%s)", acc.ID, store.MaskWxPusherUID(binding.WxPusherUID))
	return true, "ok"
}

// notifyAccountRescanAsync safely dispatches a rescan push in the background when
// YYB transitions an account to expired.
func (a *App) notifyAccountRescanAsync(acc *store.WechatAccount) {
	if acc == nil || !a.wxPusherConfigured() {
		return
	}
	accCopy := *acc
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		a.notifyAccountRescanRequired(ctx, &accCopy, "", false)
	}()
}

// ── HTTP Handlers ──────────────────────────────────────────────────────

func (a *App) buildWxPusherStatusPayload(ctx context.Context, acc *store.WechatAccount, ensureQR bool) map[string]any {
	_, _, summaryLabel := parseSummarySchedule(a.cfg.ScriptSummaryTimes)
	out := map[string]any{
		"configured":       a.wxPusherConfigured(),
		"app_name":         a.wxPusherAppName(),
		"download_url":     wxPusherDownloadURL,
		"bound":            false,
		"summary_schedule": summaryLabel,
	}
	binding, err := a.db.GetWxPusherBinding(ctx, acc.ID)
	if err == nil && binding != nil && binding.WxPusherUID != "" {
		out["bound"] = true
		out["masked_uid"] = store.MaskWxPusherUID(binding.WxPusherUID)
		out["bound_at"] = binding.BoundAt
		out["source"] = binding.Source
		return out
	}

	if !a.wxPusherConfigured() {
		return out
	}

	// If unbound and an active QR exists, check scan-qrcode-uid safely (server-side >=11s rate-limited).
	if uid, pollErr := a.pollWxPusherScanUID(ctx, acc.ID); pollErr == nil && uid != "" {
		if b, bindErr := a.completeWxPusherBinding(ctx, acc.ID, uid, "scan_poll"); bindErr == nil && b != nil {
			out["bound"] = true
			out["masked_uid"] = store.MaskWxPusherUID(b.WxPusherUID)
			out["bound_at"] = b.BoundAt
			out["source"] = b.Source
			return out
		}
	}

	now := time.Now().Unix()
	a.mu.Lock()
	sess := a.wxpSessions[acc.ID]
	if sess != nil && sess.ExpiresAt <= now+15 {
		delete(a.wxpSessions, acc.ID)
		sess = nil
	}
	a.mu.Unlock()

	if sess == nil && ensureQR {
		created, qrErr := a.createWxPusherQR(ctx, acc.ID)
		if qrErr != nil {
			out["qr_error"] = qrErr.Error()
		} else {
			sess = created
		}
	}
	if sess != nil {
		out["qr"] = map[string]any{
			"code":       sess.Code,
			"image_url":  sess.ImageURL,
			"short_url":  sess.ShortURL,
			"link":       sess.Link,
			"expires_at": sess.ExpiresAt,
		}
	}
	return out
}

// GET|POST /api/my/wxpusher/status
func (a *App) handleMyWxPusherStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	ensureQR := r.URL.Query().Get("no_qr") != "1"
	writeJSON(w, http.StatusOK, a.buildWxPusherStatusPayload(r.Context(), acc, ensureQR))
}

// POST /api/my/wxpusher/qrcode  (force refresh QR code)
func (a *App) handleMyWxPusherQRCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	if !a.wxPusherConfigured() {
		writeError(w, http.StatusServiceUnavailable, "管理员尚未配置 WXPUSHER_APP_TOKEN")
		return
	}
	sess, err := a.createWxPusherQR(r.Context(), acc.ID)
	if err != nil {
		writeError(w, http.StatusFailedDependency, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"qr": map[string]any{
			"code":       sess.Code,
			"image_url":  sess.ImageURL,
			"short_url":  sess.ShortURL,
			"link":       sess.Link,
			"expires_at": sess.ExpiresAt,
		},
	})
}

// POST /api/my/wxpusher/bind  (manual UID bind fallback)
func (a *App) handleMyWxPusherBind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	var body struct {
		UID string `json:"uid"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	uid := strings.TrimSpace(body.UID)
	if !isValidWxPusherUID(uid) {
		writeError(w, http.StatusBadRequest, "请输入以 UID_ 开头的有效 WxPusher UID")
		return
	}
	b, err := a.completeWxPusherBinding(r.Context(), acc.ID, uid, "manual")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存绑定失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bound":      true,
		"masked_uid": store.MaskWxPusherUID(b.WxPusherUID),
		"bound_at":   b.BoundAt,
		"source":     b.Source,
	})
}

// POST /api/my/wxpusher/unbind
func (a *App) handleMyWxPusherUnbind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	if err := a.db.DeleteWxPusherBinding(r.Context(), acc.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "解除绑定失败")
		return
	}
	a.mu.Lock()
	delete(a.wxpSessions, acc.ID)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"bound": false})
}

// POST /api/my/wxpusher/test
func (a *App) handleMyWxPusherTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	if !a.wxPusherConfigured() {
		writeError(w, http.StatusServiceUnavailable, "管理员尚未配置 WXPUSHER_APP_TOKEN")
		return
	}
	binding, err := a.db.GetWxPusherBinding(r.Context(), acc.ID)
	if err != nil || binding == nil || binding.WxPusherUID == "" {
		writeError(w, http.StatusBadRequest, "请先绑定 WxPusher 账号")
		return
	}

	a.mu.Lock()
	lastTest := a.wxpLastTest[acc.ID]
	if time.Since(lastTest) < wxPusherTestMinIntervalSec*time.Second {
		a.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "测试发送过于频繁，请稍后再试")
		return
	}
	a.wxpLastTest[acc.ID] = time.Now()
	a.mu.Unlock()

	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	fullName, shortName := scanChannelLabels(acc.ScanChannel())
	htmlBody := buildWxPusherCardHTML(
		"rgba(59,130,246,0.15)", "rgba(59,130,246,0.35)", "#3b82f6", "通道测试",
		"WxPusher 实时通知测试成功",
		[][2]string{
			{"绑定微信", wxMasked},
			{"授权渠道", fullName},
			{"接收标识", store.MaskWxPusherUID(binding.WxPusherUID)},
			{"发送时间", time.Now().Format("2006-01-02 15:04:05")},
		},
		"如果您在 WxPusher 客户端中看到了这条消息，说明后续「京东登录二验链接」和「重新扫码提醒」都能实时送达。",
		"",
		"",
	)
	testSummary := fmt.Sprintf("🔔 消息推送通道测试（%s）", shortName)
	if err := a.sendWxPusherMessage(r.Context(), []string{binding.WxPusherUID}, testSummary, htmlBody, ""); err != nil {
		writeError(w, http.StatusFailedDependency, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "测试消息已发送，请查看 WxPusher 客户端"})
}

// POST /api/my/refresh  (allows logged-in user to check live YYB authorization status)
func (a *App) handleMyRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	status := a.refreshLiveness(r.Context(), acc)
	updated, err := a.db.GetAccount(r.Context(), acc.ID)
	if err != nil || updated == nil {
		updated = acc
	}
	writeJSON(w, http.StatusOK, a.buildMyAccountPayload(r.Context(), updated, false, status))
}

// POST /api/wxpusher/callback  (public webhook configured in WxPusher admin console)
func (a *App) handleWxPusherCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "yyb-wxpusher-callback"})
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var payload struct {
		Action string `json:"action"`
		Data   struct {
			UID       string `json:"uid"`
			Extra     string `json:"extra"`
			Source    string `json:"source"`
			ExtraFrom string `json:"extraFrom"`
		} `json:"data"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &payload) != nil {
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": false, "msg": "invalid payload"})
		return
	}
	// Accept future WxPusher actions gracefully without returning 4xx/5xx.
	if payload.Action != "app_subscribe" {
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": true, "ignored": payload.Action})
		return
	}
	uid := strings.TrimSpace(payload.Data.UID)
	extra := strings.TrimSpace(payload.Data.Extra)
	if !isValidWxPusherUID(uid) || extra == "" {
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": true, "bound": false, "reason": "missing_or_unsigned_extra"})
		return
	}
	accID, valid := a.verifyWxPusherExtra(extra)
	if !valid {
		log.Printf("[wxpusher] rejected callback with invalid/expired extra signature")
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": false, "reason": "invalid_extra_signature"})
		return
	}
	src := strings.TrimSpace(payload.Data.Source)
	if src == "" {
		src = "callback"
	}
	if _, err := a.completeWxPusherBinding(r.Context(), accID, uid, src); err != nil {
		log.Printf("[wxpusher] callback bind account %d failed: %v", accID, err)
		writeRawJSON(w, http.StatusOK, map[string]any{"ok": false, "reason": "db_error"})
		return
	}
	log.Printf("[wxpusher] bound account %d -> %s via callback (source=%s)", accID, store.MaskWxPusherUID(uid), src)
	writeRawJSON(w, http.StatusOK, map[string]any{"ok": true, "bound": true})
}

// POST /api/wx/notify  (protected — called by QingLong JDCode.py to push per-user WxPusher alerts)
func (a *App) handleWxAlertNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Ref     string `json:"ref"`
		Event   string `json:"event"` // "jd_risk" or "rescan_required"
		RiskURL string `json:"risk_url"`
		Pin     string `json:"pin"`
		Force   bool   `json:"force"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	ref := strings.TrimSpace(body.Ref)
	if ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return
	}
	acc, err := a.db.ResolveAccount(r.Context(), ref)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "account not found: "+ref)
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	switch strings.ToLower(strings.TrimSpace(body.Event)) {
	case "jd_risk", "risk":
		riskURL := strings.TrimSpace(body.RiskURL)
		if riskURL == "" {
			writeError(w, http.StatusBadRequest, "risk_url is required for jd_risk event")
			return
		}
		_ = a.db.SetJdRiskURLWithExpiry(r.Context(), acc.ID, riskURL, riskURLTTL)
		pushed, reason := a.notifyAccountJdRisk(r.Context(), acc, body.Pin, riskURL, body.Force)
		writeJSON(w, http.StatusOK, map[string]any{"pushed": pushed, "reason": reason})

	case "rescan_required", "rescan", "expired":
		pushed, reason := a.notifyAccountRescanRequired(r.Context(), acc, body.Pin, body.Force)
		writeJSON(w, http.StatusOK, map[string]any{"pushed": pushed, "reason": reason})

	case "jd_ok", "clear_risk":
		_ = a.db.SetJdRiskURL(r.Context(), acc.ID, "")
		_ = a.db.MarkWxPusherNotified(r.Context(), acc.ID, "clear_risk", 0)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeError(w, http.StatusBadRequest, "unsupported event (expected jd_risk, rescan_required, or jd_ok)")
	}
}

// buildMyAccountPayload constructs a rich, secret-free account status & detail response for /my.
func (a *App) buildMyAccountPayload(ctx context.Context, acc *store.WechatAccount, isAdmin bool, overrideStatus string) map[string]any {
	pub := a.enrichAccountPublic(acc)
	if overrideStatus != "" {
		pub.Status = &overrideStatus
		if overrideStatus == "expired" || overrideStatus == "session_only" {
			pub.RenewalHealth = ""
		}
	}
	// Clear expired risk URL cleanly before returning to UI.
	validRisk, _ := a.db.GetJdRiskURLIfValid(ctx, acc.ID)
	if validRisk == "" {
		pub.JdRiskURL = nil
		pub.JdRiskExpireAt = nil
	}

	detail := map[string]any{
		"wxpusher_configured": a.wxPusherConfigured(),
		"wxpusher_app_name":   a.wxPusherAppName(),
		"wxpusher_bound":      false,
		"has_refresh_token":   false,
		"session_cached":      false,
		"autoauth_ready":      false,
	}
	if pub.RenewalHealth != "" {
		detail["renewal_health"] = pub.RenewalHealth
		if since, ok := a.renewalFailureSince(acc.ID); ok {
			detail["renewal_fail_since"] = since.Unix()
		}
	}

	if binding, err := a.db.GetWxPusherBinding(ctx, acc.ID); err == nil && binding != nil && binding.WxPusherUID != "" {
		masked := store.MaskWxPusherUID(binding.WxPusherUID)
		pub.WxPusherBound = true
		pub.WxPusherUID = masked
		detail["wxpusher_bound"] = true
		detail["wxpusher_uid_masked"] = masked
		detail["wxpusher_bound_at"] = binding.BoundAt
		detail["wxpusher_source"] = binding.Source
	}

	gzhInfo, _ := a.db.GetGzhBindingInfo(ctx, acc.ID, a.gzhBindTTLSeconds())
	pub.GzhBound = gzhInfo.Active
	pub.GzhExpired = gzhInfo.Expired
	pub.GzhUnsubscribed = gzhInfo.Unsubscribed
	pub.GzhExpireAt = gzhInfo.ExpireAt
	detail["gzh_bound"] = gzhInfo.Active
	detail["gzh_expired"] = gzhInfo.Expired
	detail["gzh_unsubscribed"] = gzhInfo.Unsubscribed
	detail["gzh_ever_bound"] = gzhInfo.EverBound
	detail["gzh_realtime_proxy"] = a.wxMpProxyEnabled()
	detail["gzh_ttl_days"] = a.cfg.WxBindTTLDays
	detail["gzh_name"] = a.cfg.WxGzhName
	detail["gzh_link"] = a.cfg.WxGzhLink
	if gzhInfo.BoundAt > 0 {
		detail["gzh_bound_at"] = gzhInfo.BoundAt
	}
	if gzhInfo.ExpireAt > 0 {
		detail["gzh_expire_at"] = gzhInfo.ExpireAt
	}

	if acc.Credentials != nil {
		creds := protocol.CredentialsFromMap(acc.Credentials)
		detail["scan_channel"] = acc.ScanChannel()
		if creds.CanRefresh() {
			detail["has_refresh_token"] = true
		}
		if creds.ExpiresAt > 0 {
			detail["oauth_expires_at"] = creds.ExpiresAt
		} else if exp := anyInt64(acc.Credentials["expires_at"]); exp > 0 {
			detail["oauth_expires_at"] = exp
		}
		if refAt := anyInt64(acc.Credentials["refresh_refreshed_at"]); refAt > 0 {
			detail["oauth_refreshed_at"] = refAt
		}
	} else {
		detail["scan_channel"] = acc.ScanChannel()
	}

	if sessRow, err := a.db.GetSessionAny(ctx, acc.ID, a.cfg.TCPProxy); err == nil && sessRow != nil {
		detail["session_cached"] = true
		detail["session_expires_at"] = sessRow.ExpiresAt
		detail["session_updated_at"] = sessRow.UpdatedAt
		if pskObj, ok := sessRow.SessionBlob["psk_entry"].(map[string]any); ok {
			if pskExp := anyInt64(pskObj["expired_at"]); pskExp > 0 {
				detail["psk_expires_at"] = pskExp
			}
		} else if pskObj, ok := sessRow.SessionBlob["psk"].(map[string]any); ok {
			if pskExp := anyInt64(pskObj["expired_at"]); pskExp > 0 {
				detail["psk_expires_at"] = pskExp
			}
		}
		if a.pool.HasNativeRecovery(ctx, acc.ID, a.cfg.TCPProxy) {
			detail["autoauth_ready"] = true
		}
	}
	if guid, _ := accountDeviceIdentity(acc); strings.TrimSpace(guid) != "" {
		if sub := qr.LookupDeviceSubscription(acc.ScanChannel(), guid); sub != nil {
			detail["subscription_connected"] = sub.Connected
			if sub.LastPingAt > 0 {
				detail["subscription_last_ping_at"] = sub.LastPingAt
			}
			if sub.NextPingAt > 0 {
				detail["subscription_next_ping_at"] = sub.NextPingAt
			}
		}
	}

	return map[string]any{
		"is_admin": isAdmin,
		"account":  pub,
		"detail":   detail,
	}
}

func anyInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}
