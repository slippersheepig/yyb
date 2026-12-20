package httpapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"yyb_go/internal/store"
)

// ── Transparent WeChat Official Account ("3DS电影") XML Proxy & Real-Time Unsubscribe Sniffer ──
//
// Traffic flow:
//   WeChat MP Server ──▶ yyb-main (/api/wx/mp-proxy) ──▶ mzzsfy/sillygirl (YYB_WX_MP_UPSTREAM_URL)
//
// Capabilities:
//   1. Supports Plaintext, Compatible, and Safe (AES-256-CBC) WeChat MP encryption modes + SHA1 signature verification.
//   2. Passively intercepts Event=unsubscribe to immediately pause that user's 9 MiniProgram scripts (preserving preferences)
//      and notifies them via WxPusher, while still forwarding the raw XML to SillyGirl.
//   3. Passively intercepts Event=subscribe to automatically restore previously unsubscribed bindings for the same OpenID
//      (zero re-binding friction!) while still forwarding to SillyGirl so its normal welcome message fires.
//   4. Directly handles explicit YYB commands ("yyb 绑定 123456", "绑定 123456", "yyb 续期", "yyb 解绑") so SillyGirl doesn't
//      even need yyb.js installed when proxy mode is active; ALL other messages/menus/events are forwarded untouched to SillyGirl.

var (
	wxMpBindCmdRE = regexp.MustCompile(`^(?:yyb\s+)?绑定\s*(\d{6})$`)
	wxMpProxyHTTP = &http.Client{Timeout: 4500 * time.Millisecond}
)

type wxMpIncomingXML struct {
	XMLName      xml.Name `xml:"xml"`
	ToUserName   string   `xml:"ToUserName"`
	FromUserName string   `xml:"FromUserName"`
	CreateTime   int64    `xml:"CreateTime"`
	MsgType      string   `xml:"MsgType"`
	Event        string   `xml:"Event"`
	Content      string   `xml:"Content"`
	Encrypt      string   `xml:"Encrypt"`
}

func (a *App) wxMpProxyEnabled() bool {
	return strings.TrimSpace(a.cfg.WxMpUpstreamURL) != "" || strings.TrimSpace(a.cfg.WxMpToken) != ""
}

func computeWechatSHA1(parts ...string) string {
	cp := append([]string(nil), parts...)
	sort.Strings(cp)
	sum := sha1.Sum([]byte(strings.Join(cp, "")))
	return hex.EncodeToString(sum[:])
}

func verifyWechatSignature(token, signature, timestamp, nonce string) bool {
	token = strings.TrimSpace(token)
	signature = strings.TrimSpace(strings.ToLower(signature))
	if token == "" || signature == "" || timestamp == "" || nonce == "" {
		return false
	}
	expected := computeWechatSHA1(token, timestamp, nonce)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

func verifyWechatMsgSignature(token, msgSignature, timestamp, nonce, encryptB64 string) bool {
	token = strings.TrimSpace(token)
	msgSignature = strings.TrimSpace(strings.ToLower(msgSignature))
	if token == "" || msgSignature == "" || timestamp == "" || nonce == "" || encryptB64 == "" {
		return false
	}
	expected := computeWechatSHA1(token, timestamp, nonce, encryptB64)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(msgSignature)) == 1
}

func decodeWechatAESKey(encodingAESKey string) ([]byte, error) {
	keyStr := strings.TrimSpace(encodingAESKey)
	if len(keyStr) != 43 {
		return nil, errors.New("EncodingAESKey must be 43 characters")
	}
	key, err := base64.StdEncoding.DecodeString(keyStr + "=")
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid EncodingAESKey base64")
	}
	return key, nil
}

func decryptWechatAES(encodingAESKey, encryptB64 string) (plainXML []byte, appID string, err error) {
	aesKey, err := decodeWechatAESKey(encodingAESKey)
	if err != nil {
		return nil, "", err
	}
	cipherBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encryptB64))
	if err != nil {
		return nil, "", fmt.Errorf("invalid base64 cipher: %w", err)
	}
	if len(cipherBytes) < 32 || len(cipherBytes)%aes.BlockSize != 0 {
		return nil, "", errors.New("invalid AES ciphertext block length")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, "", err
	}
	plain := make([]byte, len(cipherBytes))
	mode := cipher.NewCBCDecrypter(block, aesKey[:aes.BlockSize])
	mode.CryptBlocks(plain, cipherBytes)

	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > 32 || pad > len(plain) {
		return nil, "", errors.New("invalid PKCS7 padding")
	}
	for i := len(plain) - pad; i < len(plain); i++ {
		if int(plain[i]) != pad {
			return nil, "", errors.New("corrupt PKCS7 padding")
		}
	}
	unpadded := plain[:len(plain)-pad]
	if len(unpadded) < 20 {
		return nil, "", errors.New("decrypted payload too short")
	}
	msgLen := binary.BigEndian.Uint32(unpadded[16:20])
	if int(20+msgLen) > len(unpadded) {
		return nil, "", errors.New("decrypted message length out of bounds")
	}
	return unpadded[20 : 20+msgLen], string(unpadded[20+msgLen:]), nil
}

func encryptWechatAES(encodingAESKey, token, appID string, plainXML []byte, timestamp, nonce string) ([]byte, error) {
	aesKey, err := decodeWechatAESKey(encodingAESKey)
	if err != nil {
		return nil, err
	}
	var prefix [20]byte
	if _, err := rand.Read(prefix[:16]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(prefix[16:20], uint32(len(plainXML)))

	var raw bytes.Buffer
	raw.Write(prefix[:])
	raw.Write(plainXML)
	raw.WriteString(appID)

	const pkcsBlockSize = 32
	pad := pkcsBlockSize - (raw.Len() % pkcsBlockSize)
	if pad == 0 {
		pad = pkcsBlockSize
	}
	raw.Write(bytes.Repeat([]byte{byte(pad)}, pad))

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	cipherBytes := make([]byte, raw.Len())
	mode := cipher.NewCBCEncrypter(block, aesKey[:aes.BlockSize])
	mode.CryptBlocks(cipherBytes, raw.Bytes())
	encB64 := base64.StdEncoding.EncodeToString(cipherBytes)

	sig := computeWechatSHA1(strings.TrimSpace(token), timestamp, nonce, encB64)
	out := fmt.Sprintf(
		"<xml><Encrypt><![CDATA[%s]]></Encrypt><MsgSignature><![CDATA[%s]]></MsgSignature><TimeStamp>%s</TimeStamp><Nonce><![CDATA[%s]]></Nonce></xml>",
		escapeCDATA(encB64), escapeCDATA(sig), timestamp, escapeCDATA(nonce),
	)
	return []byte(out), nil
}

func escapeCDATA(s string) string {
	return strings.ReplaceAll(s, "]]>", "]]]]><![CDATA[>")
}

func buildWechatTextReplyXML(toUser, fromUser, content string) []byte {
	now := time.Now().Unix()
	return []byte(fmt.Sprintf(
		"<xml><ToUserName><![CDATA[%s]]></ToUserName><FromUserName><![CDATA[%s]]></FromUserName><CreateTime>%d</CreateTime><MsgType><![CDATA[text]]></MsgType><Content><![CDATA[%s]]></Content></xml>",
		escapeCDATA(toUser), escapeCDATA(fromUser), now, escapeCDATA(content),
	))
}

func (a *App) buildWxMpUpstreamTarget(r *http.Request) (string, error) {
	rawUp := strings.TrimSpace(a.cfg.WxMpUpstreamURL)
	if rawUp == "" {
		return "", errors.New("YYB_WX_MP_UPSTREAM_URL not configured")
	}
	u, err := url.Parse(rawUp)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid YYB_WX_MP_UPSTREAM_URL: %q", rawUp)
	}
	// Preserve any extra subpath after /api/wx/mp-proxy
	if idx := strings.Index(r.URL.Path, "/api/wx/mp-proxy"); idx >= 0 {
		extra := strings.TrimPrefix(r.URL.Path[idx+len("/api/wx/mp-proxy"):], "/")
		if extra != "" {
			u.Path = strings.TrimRight(u.Path, "/") + "/" + extra
		}
	}
	// Merge incoming WeChat query params (signature, timestamp, nonce, echostr, openid, encrypt_type, msg_signature)
	if r.URL.RawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = r.URL.RawQuery
		} else {
			u.RawQuery = u.RawQuery + "&" + r.URL.RawQuery
		}
	}
	return u.String(), nil
}

func (a *App) forwardToWxMpUpstream(w http.ResponseWriter, r *http.Request, rawBody []byte) {
	targetURL, err := a.buildWxMpUpstreamTarget(r)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
		return
	}
	var bodyReader io.Reader
	if len(rawBody) > 0 {
		bodyReader = bytes.NewReader(rawBody)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bodyReader)
	if err != nil {
		log.Printf("[wxmp-proxy] build upstream request failed: %v", err)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		upReq.Header.Set("User-Agent", ua)
	}
	resp, err := wxMpProxyHTTP.Do(upReq)
	if err != nil {
		log.Printf("[wxmp-proxy] upstream forward failed (%s): %v", targetURL, err)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (a *App) writeWechatPassiveReply(w http.ResponseWriter, r *http.Request, toUser, fromUser, replyText string, encryptedMode bool, extractedAppID string) {
	plainReply := buildWechatTextReplyXML(toUser, fromUser, replyText)
	if encryptedMode && strings.TrimSpace(a.cfg.WxMpAESKey) != "" && strings.TrimSpace(a.cfg.WxMpToken) != "" {
		appID := strings.TrimSpace(a.cfg.WxMpAppID)
		if appID == "" {
			appID = extractedAppID
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := r.URL.Query().Get("nonce")
		if nonce == "" {
			nonce = ts
		}
		if encXML, err := encryptWechatAES(a.cfg.WxMpAESKey, a.cfg.WxMpToken, appID, plainReply, ts, nonce); err == nil {
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(encXML)
			return
		} else {
			log.Printf("[wxmp-proxy] AES reply encrypt failed: %v", err)
		}
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plainReply)
}

// handleWxMpProxy handles GET (URL verification) and POST (WeChat Official Account XML push).
func (a *App) handleWxMpProxy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	signature := q.Get("signature")
	timestamp := q.Get("timestamp")
	nonce := q.Get("nonce")
	token := strings.TrimSpace(a.cfg.WxMpToken)

	// 1. GET: WeChat MP Server URL Verification (echostr)
	if r.Method == http.MethodGet {
		if strings.TrimSpace(a.cfg.WxMpUpstreamURL) != "" {
			a.forwardToWxMpUpstream(w, r, nil)
			return
		}
		if token != "" && !verifyWechatSignature(token, signature, timestamp, nonce) {
			writeError(w, http.StatusForbidden, "invalid wechat signature")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(q.Get("echostr")))
		return
	}

	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
		return
	}

	// Verify official WeChat signature whenever YYB_WX_MP_TOKEN is configured.
	encryptType := strings.ToLower(strings.TrimSpace(q.Get("encrypt_type")))
	msgSignature := q.Get("msg_signature")

	var outer wxMpIncomingXML
	_ = xml.Unmarshal(rawBody, &outer)

	isEncrypted := encryptType == "aes" && strings.TrimSpace(outer.Encrypt) != ""
	if token != "" {
		sigOK := verifyWechatSignature(token, signature, timestamp, nonce)
		if isEncrypted && msgSignature != "" {
			sigOK = sigOK && verifyWechatMsgSignature(token, msgSignature, timestamp, nonce, outer.Encrypt)
		}
		if !sigOK {
			log.Printf("[wxmp-proxy] rejected POST with invalid WeChat signature (ip=%s)", r.RemoteAddr)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("invalid signature"))
			return
		}
	}

	// Decrypt Safe-mode XML if applicable; plaintext & compatible modes already carry plain fields in outer.
	msg := outer
	extractedAppID := ""
	if isEncrypted && strings.TrimSpace(outer.FromUserName) == "" {
		if strings.TrimSpace(a.cfg.WxMpAESKey) == "" {
			log.Printf("[wxmp-proxy] received AES-encrypted message but YYB_WX_MP_AES_KEY is not set; forwarding untouched")
			a.forwardToWxMpUpstream(w, r, rawBody)
			return
		}
		plainXML, appID, decErr := decryptWechatAES(a.cfg.WxMpAESKey, outer.Encrypt)
		if decErr != nil {
			log.Printf("[wxmp-proxy] AES decrypt failed: %v; forwarding untouched", decErr)
			a.forwardToWxMpUpstream(w, r, rawBody)
			return
		}
		extractedAppID = appID
		var inner wxMpIncomingXML
		if xmlErr := xml.Unmarshal(plainXML, &inner); xmlErr == nil {
			msg = inner
		}
	}

	fromUser := strings.TrimSpace(msg.FromUserName)
	toUser := strings.TrimSpace(msg.ToUserName)
	msgType := strings.ToLower(strings.TrimSpace(msg.MsgType))
	eventType := strings.ToLower(strings.TrimSpace(msg.Event))

	// 2. Real-time Event=unsubscribe -> immediately pause scripts (preserving prefs) & notify via WxPusher, then forward to SillyGirl.
	if msgType == "event" && eventType == "unsubscribe" && fromUser != "" {
		affected, err := a.db.MarkGzhUnsubscribedByRawOpenID(r.Context(), fromUser)
		if err != nil {
			log.Printf("[wxmp-proxy] mark unsubscribed failed (%s): %v", store.MaskWxPusherUID(fromUser), err)
		} else if len(affected) > 0 {
			log.Printf("[wxmp-proxy] detected REAL-TIME unsubscribe for %s -> paused %d YYB account(s)",
				store.MaskWxPusherUID(fromUser), len(affected))
			for i := range affected {
				a.notifyAccountGzhStateAsync(&affected[i], false)
			}
		}
		a.forwardToWxMpUpstream(w, r, rawBody)
		return
	}

	// 3. Real-time Event=subscribe -> auto-restore previously unsubscribed bindings seamlessly, then forward to SillyGirl.
	if msgType == "event" && eventType == "subscribe" && fromUser != "" {
		restored, err := a.db.RestoreGzhSubscribedByRawOpenID(r.Context(), fromUser)
		if err != nil {
			log.Printf("[wxmp-proxy] restore subscribed failed (%s): %v", store.MaskWxPusherUID(fromUser), err)
		} else if len(restored) > 0 {
			log.Printf("[wxmp-proxy] detected REAL-TIME re-subscribe for %s -> auto-restored %d YYB account(s)",
				store.MaskWxPusherUID(fromUser), len(restored))
			for i := range restored {
				a.notifyAccountGzhStateAsync(&restored[i], true)
			}
		}
		a.forwardToWxMpUpstream(w, r, rawBody)
		return
	}

	// 4. Direct handling for explicit YYB bind / renew / unbind text commands (works even without yyb.js in SillyGirl!).
	if msgType == "text" && fromUser != "" {
		text := strings.TrimSpace(msg.Content)
		if m := wxMpBindCmdRE.FindStringSubmatch(text); len(m) == 2 {
			bindCode := m[1]
			gid := "wxmp_" + fromUser
			accID, bindErr := a.db.BindWxUser(r.Context(), bindCode, gid)
			if bindErr != nil {
				a.writeWechatPassiveReply(w, r, fromUser, toUser, fmt.Sprintf("绑定失败：%s", bindErr.Error()), isEncrypted, extractedAppID)
				return
			}
			var reply string
			if ttlSec := a.gzhBindTTLSeconds(); ttlSec > 0 {
				expStr := time.Unix(time.Now().Unix()+ttlSec, 0).In(scriptBeijingTZ).Format("2006-01-02")
				reply = fmt.Sprintf("✅ 绑定成功！已解锁「%s」全部微信小程序定时任务权限（有效期 %d 天，至 %s）。到期前发送「yyb 续期」即可秒续。",
					a.cfg.WxGzhName, a.cfg.WxBindTTLDays, expStr)
			} else {
				reply = fmt.Sprintf("✅ 绑定成功！已为您解锁「%s」全部微信小程序定时任务权限。保持关注期间长期有效、无需重复验证，请返回网页端自由选择需要运行的脚本！", a.cfg.WxGzhName)
			}
			_, _ = a.db.PushWxMessage(r.Context(), accID, "bind_ok", reply)
			a.writeWechatPassiveReply(w, r, fromUser, toUser, reply, isEncrypted, extractedAppID)
			return
		}

		if text == "yyb 续期" || text == "续期" {
			renewed, enabledScripts, newBoundAt, rErr := a.db.RenewWxByGzhOpenID(r.Context(), fromUser)
			if rErr != nil {
				a.writeWechatPassiveReply(w, r, fromUser, toUser, "续期失败："+rErr.Error(), isEncrypted, extractedAppID)
				return
			}
			if renewed == 0 {
				// If user never bound YYB and simply typed "续期" for another SillyGirl plugin, pass through!
				if text == "续期" {
					a.forwardToWxMpUpstream(w, r, rawBody)
					return
				}
				a.writeWechatPassiveReply(w, r, fromUser, toUser,
					fmt.Sprintf("尚未查到您的绑定记录，请先在 YYB 网页端获取 6 位绑定码并发送「yyb 绑定 绑定码」。"),
					isEncrypted, extractedAppID)
				return
			}
			var reply string
			if ttlSec := a.gzhBindTTLSeconds(); ttlSec > 0 {
				expStr := time.Unix(newBoundAt+ttlSec, 0).In(scriptBeijingTZ).Format("2006-01-02")
				reply = fmt.Sprintf("✅ 续期成功！「%s」验证已延长至 %s，您勾选的 %d 项定时任务将继续自动运行。", a.cfg.WxGzhName, expStr, enabledScripts)
			} else {
				reply = fmt.Sprintf("✅ 您的「%s」关注验证处于实时守护长期有效状态，已勾选的 %d 项定时任务正在正常运行，无需手动续期。", a.cfg.WxGzhName, enabledScripts)
			}
			a.writeWechatPassiveReply(w, r, fromUser, toUser, reply, isEncrypted, extractedAppID)
			return
		}

		if text == "yyb 解绑" {
			removed, uErr := a.db.UnbindWxByGzhOpenID(r.Context(), fromUser)
			if uErr != nil {
				a.writeWechatPassiveReply(w, r, fromUser, toUser, "解绑失败："+uErr.Error(), isEncrypted, extractedAppID)
				return
			}
			if removed == 0 {
				a.writeWechatPassiveReply(w, r, fromUser, toUser, "当前公众号尚未绑定任何 YYB 账号。", isEncrypted, extractedAppID)
				return
			}
			a.writeWechatPassiveReply(w, r, fromUser, toUser,
				fmt.Sprintf("已解除 %d 个账号与「%s」的绑定，对应小程序定时任务已暂停。", removed, a.cfg.WxGzhName),
				isEncrypted, extractedAppID)
			return
		}
	}

	// 5. All other messages/events (movies, menus, Qinglong, SillyGirl plugins) -> forward untouched!
	a.forwardToWxMpUpstream(w, r, rawBody)
}

func (a *App) notifyAccountGzhStateAsync(acc *store.WechatAccount, restored bool) {
	if acc == nil || !a.wxPusherConfigured() {
		return
	}
	accCopy := *acc
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		binding, err := a.db.GetWxPusherBinding(ctx, accCopy.ID)
		if err != nil || binding == nil || strings.TrimSpace(binding.WxPusherUID) == "" {
			return
		}
		wxMasked := maskDisplayName(deref(accCopy.Nickname))
		if wxMasked == "" {
			wxMasked = maskDisplayName(accCopy.OpenID)
		}
		nowStr := time.Now().In(scriptBeijingTZ).Format("2006-01-02 15:04")
		myURL := a.publicWebURL("/my")
		var sum, body string
		if restored {
			sum = fmt.Sprintf("🎉 欢迎重新关注「%s」，定时任务已自动恢复", a.cfg.WxGzhName)
			body = buildWxPusherCardHTML(
				"rgba(16,185,129,0.15)", "rgba(16,185,129,0.35)", "#10b981", "已自动恢复",
				fmt.Sprintf("欢迎回到「%s」，自动任务已恢复", a.cfg.WxGzhName),
				[][2]string{
					{"微信账号", wxMasked},
					{"恢复时间", nowStr},
				},
				"系统检测到您已重新关注公众号，您之前勾选的所有微信小程序定时任务已自动恢复运行，无需重新绑定！",
				"前往我的账号中心",
				myURL,
			)
		} else {
			sum = fmt.Sprintf("⚠️ 检测到取关「%s」，小程序定时任务已暂停", a.cfg.WxGzhName)
			body = buildWxPusherCardHTML(
				"rgba(239,68,68,0.15)", "rgba(239,68,68,0.35)", "#ef4444", "任务已暂停",
				fmt.Sprintf("检测到已取消关注「%s」", a.cfg.WxGzhName),
				[][2]string{
					{"微信账号", wxMasked},
					{"检测时间", nowStr},
				},
				"您的微信小程序定时任务已自动暂停，原勾选配置已为您完整保留。如需恢复，直接重新关注「"+a.cfg.WxGzhName+"」公众号即可自动生效，无需重新绑定！",
				"查看我的账号中心",
				myURL,
			)
		}
		if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, myURL); err != nil {
			log.Printf("[wxmp-proxy] WxPusher state notify (restored=%v) for account %d failed: %v", restored, accCopy.ID, err)
		}
	}()
}
