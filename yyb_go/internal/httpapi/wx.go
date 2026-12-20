package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"yyb_go/internal/store"
)

// ── HTTP handlers for WeChat Official Account ("3DS电影") binding & SillyGirl integration ──

func (a *App) gzhBindTTLSeconds() int64 {
	if a.cfg.WxBindTTLDays <= 0 {
		return 0
	}
	return int64(a.cfg.WxBindTTLDays) * 86400
}

// verifyWxBindSecret verifies calls from the SillyGirl plugin (yyb.js).
// Uses YYB_WX_BIND_SECRET when configured, falling back to YYB_API_TOKEN when set.
func (a *App) verifyWxBindSecret(r *http.Request) bool {
	expected := strings.TrimSpace(a.cfg.WxBindSecret)
	if expected == "" {
		expected = strings.TrimSpace(a.cfg.APIToken)
	}
	if expected == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-YYB-Bind-Secret"))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(auth, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func isAllowedGzhGID(gid string) bool {
	gid = strings.TrimSpace(gid)
	if len(gid) < 4 || len(gid) > 128 {
		return false
	}
	lower := strings.ToLower(gid)
	// Reject obvious non-WeChat-MP IM prefixes from multi-platform SillyGirl instances.
	for _, blocked := range []string{"qq_", "tg_", "telegram_", "ding_", "feishu_", "web_", "ntqq_"} {
		if strings.HasPrefix(lower, blocked) {
			return false
		}
	}
	return true
}

// POST /api/wx/bind-code  (requires yyb_user session cookie)
// Returns the current 6-digit bind code for the logged-in yyb account.
func (a *App) handleWxBindCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	info, _ := a.db.GetGzhBindingInfo(r.Context(), acc.ID, a.gzhBindTTLSeconds())
	if info.Active {
		writeJSON(w, http.StatusOK, map[string]any{
			"bound":          true,
			"expired":        false,
			"unsubscribed":   false,
			"ever_bound":     true,
			"realtime_proxy": a.wxMpProxyEnabled(),
			"bound_at":       info.BoundAt,
			"expire_at":      info.ExpireAt,
			"ttl_days":       a.cfg.WxBindTTLDays,
			"gzh_openid":     store.MaskWxPusherUID(info.GzhOpenID),
			"gzh_link":       a.cfg.WxGzhLink,
			"gzh_name":       a.cfg.WxGzhName,
		})
		return
	}
	code, err := a.db.CreateBindCode(r.Context(), acc.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成绑定码失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bind_code":      code,
		"bound":          false,
		"expired":        info.Expired,
		"unsubscribed":   info.Unsubscribed,
		"ever_bound":     info.EverBound,
		"realtime_proxy": a.wxMpProxyEnabled(),
		"expire_at":      info.ExpireAt,
		"ttl_days":       a.cfg.WxBindTTLDays,
		"gzh_link":       a.cfg.WxGzhLink,
		"gzh_name":       a.cfg.WxGzhName,
	})
}

// GET|POST /api/wx/bind-status  (requires yyb_user session cookie)
func (a *App) handleWxBindStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	info, _ := a.db.GetGzhBindingInfo(r.Context(), acc.ID, a.gzhBindTTLSeconds())
	if info.Active {
		writeJSON(w, http.StatusOK, map[string]any{
			"bound":          true,
			"expired":        false,
			"unsubscribed":   false,
			"ever_bound":     true,
			"realtime_proxy": a.wxMpProxyEnabled(),
			"bound_at":       info.BoundAt,
			"expire_at":      info.ExpireAt,
			"ttl_days":       a.cfg.WxBindTTLDays,
			"gzh_openid":     store.MaskWxPusherUID(info.GzhOpenID),
			"gzh_link":       a.cfg.WxGzhLink,
			"gzh_name":       a.cfg.WxGzhName,
		})
		return
	}
	code, _ := a.db.GetPendingBindCode(r.Context(), acc.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"bound":          false,
		"expired":        info.Expired,
		"unsubscribed":   info.Unsubscribed,
		"ever_bound":     info.EverBound,
		"realtime_proxy": a.wxMpProxyEnabled(),
		"bound_at":       info.BoundAt,
		"expire_at":      info.ExpireAt,
		"ttl_days":       a.cfg.WxBindTTLDays,
		"bind_code":      code,
		"gzh_link":       a.cfg.WxGzhLink,
		"gzh_name":       a.cfg.WxGzhName,
	})
}

// POST /api/wx/bind  (called by SillyGirl plugin yyb.js — protected by YYB_WX_BIND_SECRET / YYB_API_TOKEN)
// Body: { "bind_code": "123456", "gid": "wxmp_abc123" }
func (a *App) handleWxBind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.verifyWxBindSecret(r) {
		writeRawJSON(w, http.StatusUnauthorized, map[string]string{
			"message": "鉴权失败：请在傻妞插件 yyb.js 中配置与服务端一致的 bindSecret（YYB_WX_BIND_SECRET 或 YYB_API_TOKEN）",
		})
		return
	}
	var body struct {
		BindCode string `json:"bind_code"`
		GID      string `json:"gid"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil || strings.TrimSpace(body.BindCode) == "" || strings.TrimSpace(body.GID) == "" {
		writeRawJSON(w, http.StatusOK, map[string]string{"message": "请输入完整指令，格式：yyb 绑定 您的6位绑定码"})
		return
	}
	body.BindCode = strings.TrimSpace(body.BindCode)
	body.GID = strings.TrimSpace(body.GID)
	if !isAllowedGzhGID(body.GID) {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("请在「%s」微信公众号对话窗口内发送绑定指令，不支持通过其他聊天渠道绑定。", a.cfg.WxGzhName),
		})
		return
	}

	accID, err := a.db.BindWxUser(r.Context(), body.BindCode, body.GID)
	if err != nil {
		writeRawJSON(w, http.StatusOK, map[string]string{"message": fmt.Sprintf("绑定失败：%s", err.Error())})
		return
	}

	ttlHint := ""
	if ttlSec := a.gzhBindTTLSeconds(); ttlSec > 0 {
		expStr := time.Unix(time.Now().Unix()+ttlSec, 0).In(scriptBeijingTZ).Format("2006-01-02")
		ttlHint = fmt.Sprintf("\n\n📅 本次验证有效期 %d 天（至 %s）。到期前 WxPusher 会自动提醒，届时无需打开网页或重新拿码，直接在本公众号发送「yyb 续期」即可秒续 %d 天！",
			a.cfg.WxBindTTLDays, expStr, a.cfg.WxBindTTLDays)
	}
	replyMsg := fmt.Sprintf("✅ 绑定成功！已为您解锁「%s」全部微信小程序定时任务权限，请返回网页端自由选择需要运行的脚本。%s", a.cfg.WxGzhName, ttlHint)
	_, _ = a.db.PushWxMessage(r.Context(), accID, "bind_ok", replyMsg)
	writeRawJSON(w, http.StatusOK, map[string]string{"message": replyMsg})
}

// POST /api/wx/renew  (called by SillyGirl plugin yyb.js on "yyb 续期" / "续期" — protected by secret)
// Extends bound_at without needing a web-generated 6-digit code.
// Body: { "gid": "wxmp_abc123" }
func (a *App) handleWxRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.verifyWxBindSecret(r) {
		writeRawJSON(w, http.StatusUnauthorized, map[string]string{
			"message": "鉴权失败：请在傻妞插件 yyb.js 中配置与服务端一致的 bindSecret",
		})
		return
	}
	var body struct {
		GID string `json:"gid"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil || strings.TrimSpace(body.GID) == "" {
		writeRawJSON(w, http.StatusBadRequest, map[string]string{"message": "缺少 gid 参数"})
		return
	}
	body.GID = strings.TrimSpace(body.GID)
	if !isAllowedGzhGID(body.GID) {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("请在「%s」微信公众号对话窗口内发送「yyb 续期」。", a.cfg.WxGzhName),
		})
		return
	}
	renewed, enabledScripts, newBoundAt, err := a.db.RenewWxByGzhOpenID(r.Context(), body.GID)
	if err != nil {
		writeRawJSON(w, http.StatusInternalServerError, map[string]string{"message": "续期失败：" + err.Error()})
		return
	}
	if renewed == 0 {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("尚未查到您的首次绑定记录。请先登录 YYB 网页端生成 6 位绑定码，并在「%s」发送「yyb 绑定 绑定码」完成首次绑定（后续续期只需直接发「yyb 续期」即可）。", a.cfg.WxGzhName),
		})
		return
	}
	if ttlSec := a.gzhBindTTLSeconds(); ttlSec > 0 {
		expStr := time.Unix(newBoundAt+ttlSec, 0).In(scriptBeijingTZ).Format("2006-01-02")
		writeRawJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("✅ 续期成功！「%s」关注验证已延长 %d 天（有效期至 %s），您勾选的 %d 项微信小程序定时任务将继续按计划自动运行。",
				a.cfg.WxGzhName, a.cfg.WxBindTTLDays, expStr, enabledScripts),
		})
		return
	}
	writeRawJSON(w, http.StatusOK, map[string]string{
		"message": fmt.Sprintf("✅ 验证状态正常！您勾选的 %d 项微信小程序定时任务正在按计划自动运行。", enabledScripts),
	})
}

// POST /api/wx/unbind  (called by SillyGirl plugin on "yyb 解绑" or unsubscribe event — protected by secret)
// Body: { "gid": "wxmp_abc123" }
func (a *App) handleWxUnbind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.verifyWxBindSecret(r) {
		writeRawJSON(w, http.StatusUnauthorized, map[string]string{"message": "鉴权失败"})
		return
	}
	var body struct {
		GID string `json:"gid"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil || strings.TrimSpace(body.GID) == "" {
		writeRawJSON(w, http.StatusBadRequest, map[string]string{"message": "缺少 gid 参数"})
		return
	}
	removed, err := a.db.UnbindWxByGzhOpenID(r.Context(), body.GID)
	if err != nil {
		writeRawJSON(w, http.StatusInternalServerError, map[string]string{"message": "解绑失败：" + err.Error()})
		return
	}
	if removed == 0 {
		writeRawJSON(w, http.StatusOK, map[string]string{"message": "当前公众号尚未绑定任何 YYB 账号。"})
		return
	}
	writeRawJSON(w, http.StatusOK, map[string]string{
		"message": fmt.Sprintf("已解除 %d 个账号与「%s」的公众号绑定，对应小程序定时任务已暂停。", removed, a.cfg.WxGzhName),
	})
}

// GET /api/wx/pending?gid=wxmp_abc123  (called by SillyGirl plugin — protected by secret)
// Returns up to N pending messages for the user; marks them read on return.
func (a *App) handleWxPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.verifyWxBindSecret(r) {
		writeRawJSON(w, http.StatusUnauthorized, map[string]string{"status": "error", "data": "鉴权失败，请检查 yyb.js 中的 bindSecret 配置"})
		return
	}
	gid := strings.TrimSpace(r.URL.Query().Get("gid"))
	if gid == "" {
		writeRawJSON(w, http.StatusOK, map[string]string{"status": "error", "data": "缺少 gid 参数"})
		return
	}
	acc, err := a.db.GetAccountByGzhOpenID(r.Context(), gid)
	if err != nil {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"status": "idle",
			"data":   "未找到绑定的YYB账号，请先在YYB网页端生成绑定码，然后在公众号发送「yyb 绑定 绑定码」",
		})
		return
	}
	// Active interaction inside the official account silently refreshes binding TTL as a courtesy.
	if isAllowedGzhGID(gid) {
		_, _, _, _ = a.db.RenewWxByGzhOpenID(r.Context(), gid)
	}
	msgs, err := a.db.FetchPendingMessages(r.Context(), acc.ID)
	if err != nil {
		writeRawJSON(w, http.StatusOK, map[string]string{"status": "error", "data": "获取消息失败"})
		return
	}
	if len(msgs) == 0 {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"status": "idle",
			"data":   "当前没有待取的消息。在YYB扫码登录或进行京东验证后会在这里显示。",
		})
		return
	}
	var b strings.Builder
	for i, m := range msgs {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(m.Content)
	}
	_ = a.db.MarkMessagesRead(r.Context(), acc.ID)
	writeRawJSON(w, http.StatusOK, map[string]string{"status": "done", "data": b.String()})
}

// POST /api/wx/push  (protected — API token or admin session)
// Body: { "wechat_account_id": 1, "msg_type": "login", "content": "..." }
func (a *App) handleWxPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		WechatAccountID int64  `json:"wechat_account_id"`
		MsgType         string `json:"msg_type"`
		Content         string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.WechatAccountID == 0 || body.Content == "" {
		writeError(w, http.StatusBadRequest, "wechat_account_id and content required")
		return
	}
	if body.MsgType == "" {
		body.MsgType = "notification"
	}
	_, err := a.db.PushWxMessage(r.Context(), body.WechatAccountID, body.MsgType, body.Content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ── helper: get account from yyb_user session cookie ──

func (a *App) getSessionAccount(w http.ResponseWriter, r *http.Request) (*store.WechatAccount, bool) {
	token, _ := getCookie(r, "yyb_user")
	if token != "" {
		sess, err := a.db.GetUserSession(r.Context(), token)
		if err == nil && sess != nil {
			acc, err := a.db.GetAccount(r.Context(), sess.WechatAccountID)
			if err == nil && acc != nil {
				return acc, true
			}
		}
	}
	writeError(w, http.StatusUnauthorized, "请先扫码登录")
	return nil, false
}
