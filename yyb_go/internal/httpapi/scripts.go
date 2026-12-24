package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/store"
)

// ── Whitelisted 10 WeChat MiniProgram Automation Scripts (Architecture A2) ──
// Execution runs inside the remote Python worker (AUTORPOST_URL / jdback-main).
// Users select scripts in /my (gated on following & binding "3DS电影" GZH),
// never run manually, and receive aggregated WxPusher digests after scheduled waves.

var scriptBeijingTZ = time.FixedZone("Asia/Shanghai", 8*3600)

type ScriptSpec struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	Filename      string `json:"filename"`
	AppID         string `json:"app_id"`
	Description   string `json:"description"`
	CronDesc      string `json:"cron_desc"`
	Hours         []int  `json:"-"`
	Minute        int    `json:"-"`
	TimeoutSec    int    `json:"timeout_sec"`
	RequiresPhone bool   `json:"requires_phone"`
}

var scriptCatalog = []ScriptSpec{
	{
		Key:         "fzqd",
		Name:        "飞猪签到",
		Filename:    "fzqd.py",
		AppID:       "wx6a96c49f29850eb5",
		Description: "里程签到、现金红包签到及余额满 20 元提现提醒",
		CronDesc:    "每天 08:16",
		Hours:       []int{8},
		Minute:      16,
		TimeoutSec:  180,
	},
	{
		Key:         "txbbs",
		Name:        "微信支付提现笔笔省",
		Filename:    "txbbs.py",
		AppID:       "wxdb3c0e388702f785",
		Description: "微信支付免费提现额度/立减券自动领取与查询",
		CronDesc:    "每天 11:10、12:10",
		Hours:       []int{11, 12},
		Minute:      10,
		TimeoutSec:  180,
	},
	{
		Key:         "xiaomi",
		Name:        "小米社区任务",
		Filename:    "xiaomi.py",
		AppID:       "wx240a4a764023c444",
		Description: "小米社区微信小程序日常成长任务自动执行",
		CronDesc:    "每天 08:15、20:15",
		Hours:       []int{8, 20},
		Minute:      15,
		TimeoutSec:  240,
	},
	{
		Key:         "qqmusic",
		Name:        "QQ音乐签到",
		Filename:    "qqmusic.py",
		AppID:       "wxada7aab80ba27074",
		Description: "绿钻成长值签到、金币签到、每日任务与抽奖活动",
		CronDesc:    "每天 00:05、08:05、10:05、12:05、16:05、20:05、22:05",
		Hours:       []int{0, 8, 10, 12, 16, 20, 22},
		Minute:      5,
		TimeoutSec:  300,
	},
	{
		Key:         "yd10086",
		Name:        "中国移动10086+签到",
		Filename:    "yd10086.py",
		AppID:       "wx43aab19a93a3a6f2",
		Description: "10086+ 微信小程序「签到有礼」每日签到与任务领奖",
		CronDesc:    "每天 08:37",
		Hours:       []int{8},
		Minute:      37,
		TimeoutSec:  240,
	},
	{
		Key:         "nfhk",
		Name:        "南方航空签到",
		Filename:    "nfhk.py",
		AppID:       "wx729238547ac7a14c",
		Description: "南航明珠会员「天天签到」、连续签到奖励与待领奖品",
		CronDesc:    "每天 08:06",
		Hours:       []int{8},
		Minute:      6,
		TimeoutSec:  180,
	},
	{
		Key:         "hlcx",
		Name:        "哈啰出行",
		Filename:    "hlcx.py",
		AppID:       "wxb937e3d0b3ca117e",
		Description: "哈啰出行微信小程序每日签到与奖励金/余额查询",
		CronDesc:    "每天 08:35",
		Hours:       []int{8},
		Minute:      35,
		TimeoutSec:  180,
	},
	{
		Key:           "workbuddy",
		Name:          "WorkBuddy签到",
		Filename:      "WorkBuddy_yyb.py",
		AppID:         "wx907c65e5e107ddcf",
		Description:   "WorkBuddy 自动打卡、成长任务与互动领奖（首次登录需授权微信手机号）",
		CronDesc:      "每天 07:31、12:31、23:31",
		Hours:         []int{7, 12, 23},
		Minute:        31,
		TimeoutSec:    420,
		RequiresPhone: true,
	},
	{
		Key:         "sfsy",
		Name:        "顺丰速运自动任务",
		Filename:    "sfsy.py",
		AppID:       "wxd4185d00bf7e08ac",
		Description: "顺丰速运日常积分任务、签到及会员日活动自动执行",
		CronDesc:    "每天 09:01、21:01",
		Hours:       []int{9, 21},
		Minute:      1,
		TimeoutSec:  300,
	},
	{
		Key:         "lxxf",
		Name:        "乐学先锋领鸡蛋",
		Filename:    "lxxf.py",
		AppID:       "wx6a227859dbec4a88",
		Description: "企鹅乐学先锋每日签到、听课领蛋、百万答题抽奖、分享与喂小鸡",
		CronDesc:    "每天 10:18",
		Hours:       []int{10},
		Minute:      18,
		TimeoutSec:  2100,
	},
}

func findScriptSpec(key string) (ScriptSpec, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, s := range scriptCatalog {
		if s.Key == key {
			return s, true
		}
	}
	return ScriptSpec{}, false
}

func scriptNameForKey(key string) string {
	if s, ok := findScriptSpec(key); ok {
		return s.Name
	}
	return key
}

type summaryTimeSlot struct {
	Hour   int
	Minute int
}

func parseSummarySchedule(raw string) (immediate bool, slots []summaryTimeSlot, label string) {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "immediate") {
		return true, nil, "每批脚本执行完成后立即推送"
	}
	if raw == "" {
		raw = "09:15,13:00,23:45"
	}
	var labels []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		pieces := strings.Split(part, ":")
		if len(pieces) != 2 {
			continue
		}
		h, err1 := strconv.Atoi(strings.TrimSpace(pieces[0]))
		m, err2 := strconv.Atoi(strings.TrimSpace(pieces[1]))
		if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			continue
		}
		norm := fmt.Sprintf("%02d:%02d", h, m)
		if !seen[norm] {
			seen[norm] = true
			slots = append(slots, summaryTimeSlot{Hour: h, Minute: m})
			labels = append(labels, norm)
		}
	}
	if len(slots) == 0 {
		slots = []summaryTimeSlot{{9, 15}, {13, 0}, {23, 45}}
		labels = []string{"09:15", "13:00", "23:45"}
	}
	return false, slots, "每天 " + strings.Join(labels, " / ") + "（北京时间）WxPusher 汇总推送"
}

// ── Background Scheduler & Remote A2 Worker Dispatch ──

func (a *App) StartScriptScheduler(ctx context.Context) {
	if !a.cfg.ScriptSchedulerEnabled {
		log.Printf("[scripts] scheduler disabled via YYB_SCRIPT_SCHEDULER_ENABLED=0")
		return
	}
	immediate, summarySlots, summaryLabel := parseSummarySchedule(a.cfg.ScriptSummaryTimes)
	log.Printf("[scripts] scheduler started (timezone=Asia/Shanghai, autopost_configured=%v, digest=%s)",
		strings.TrimSpace(a.cfg.AutopostURL) != "", summaryLabel)

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	fired := map[string]bool{}
	lastPruneDay := ""

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			bj := now.In(scriptBeijingTZ)
			dayKey := bj.Format("2006-01-02")
			if dayKey != lastPruneDay {
				fired = map[string]bool{}
				lastPruneDay = dayKey
			}
			hour, minute := bj.Hour(), bj.Minute()

			for _, spec := range scriptCatalog {
				if spec.Minute != minute {
					continue
				}
				hourMatch := false
				for _, h := range spec.Hours {
					if h == hour {
						hourMatch = true
						break
					}
				}
				if !hourMatch {
					continue
				}
				slotID := fmt.Sprintf("script:%s:%s-%02d:%02d", spec.Key, dayKey, hour, minute)
				if fired[slotID] {
					continue
				}
				fired[slotID] = true
				go a.executeScheduledScript(ctx, spec, immediate)
			}

			if !immediate {
				for _, st := range summarySlots {
					if st.Hour == hour && st.Minute == minute {
						slotID := fmt.Sprintf("digest:%s-%02d:%02d", dayKey, hour, minute)
						if fired[slotID] {
							continue
						}
						fired[slotID] = true
						go func() {
							flushCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
							defer cancel()
							a.flushScriptDigests(flushCtx)
						}()
					}
				}
			}

			// Daily 10:00 Beijing time: send 1-time-per-cycle WxPusher renewal reminders
			// for users whose official account verification expires within 3 days.
			if hour == 10 && minute == 0 && a.gzhBindTTLSeconds() > 0 {
				remindSlot := "gzh_remind:" + dayKey
				if !fired[remindSlot] {
					fired[remindSlot] = true
					go func() {
						remCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
						defer cancel()
						a.checkExpiringGzhBindings(remCtx)
					}()
				}
			}
		}
	}
}

func (a *App) tryStartScriptRun(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runningScripts[key] {
		return false
	}
	a.runningScripts[key] = true
	return true
}

func (a *App) finishScriptRun(key string) {
	a.mu.Lock()
	delete(a.runningScripts, key)
	a.mu.Unlock()
}

func (a *App) isScriptRunning(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runningScripts[key]
}

func parseLxxfMainRefs(raw string) map[string]bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	lower := strings.ToLower(trimmed)
	if lower == "off" || lower == "none" || lower == "0" || lower == "false" {
		return nil
	}
	out := map[string]bool{}
	for _, token := range strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		token = strings.TrimSpace(token)
		if token != "" {
			out[token] = true
		}
	}
	return out
}

func isLxxfMainAccount(acc store.WechatAccount, refs map[string]bool) bool {
	if len(refs) == 0 {
		return false
	}
	if oid := strings.TrimSpace(acc.OpenID); oid != "" && refs[oid] {
		return true
	}
	if acc.ID > 0 && refs[strconv.FormatInt(acc.ID, 10)] {
		return true
	}
	if acc.Alias != nil {
		if alias := strings.TrimSpace(*acc.Alias); alias != "" && refs[alias] {
			return true
		}
	}
	return false
}

// partitionAccountsForScript separates scout accounts (firstPhase) from locked main
// account(s) (lastPhase) for "lxxf" so scouts populate the shared daily quiz answer
// bank completely before the main account runs.
func partitionAccountsForScript(specKey, rawMainRef string, accounts []store.WechatAccount) (firstPhase, lastPhase []store.WechatAccount) {
	if specKey != "lxxf" || len(accounts) <= 1 {
		return accounts, nil
	}
	refs := parseLxxfMainRefs(rawMainRef)
	if len(refs) == 0 {
		return accounts, nil
	}
	for _, acc := range accounts {
		if isLxxfMainAccount(acc, refs) {
			lastPhase = append(lastPhase, acc)
		} else {
			firstPhase = append(firstPhase, acc)
		}
	}
	if len(firstPhase) == 0 {
		return lastPhase, nil
	}
	return firstPhase, lastPhase
}

func (a *App) executeScheduledScript(ctx context.Context, spec ScriptSpec, pushImmediate bool) {
	if strings.TrimSpace(a.cfg.AutopostURL) == "" {
		return
	}
	disabledMap, err := a.db.GetGlobalDisabledScripts(ctx)
	if err == nil && disabledMap[spec.Key] {
		log.Printf("[scripts] skip %s: globally disabled by admin", spec.Key)
		return
	}
	if !a.tryStartScriptRun(spec.Key) {
		log.Printf("[scripts] skip %s: previous batch still running", spec.Key)
		return
	}
	defer a.finishScriptRun(spec.Key)

	accounts, err := a.db.ListEligibleAccountsForScript(ctx, spec.Key, a.gzhBindTTLSeconds())
	if err != nil {
		log.Printf("[scripts] query eligible accounts for %s failed: %v", spec.Key, err)
		return
	}
	if len(accounts) == 0 {
		return
	}

	firstPhase, lastPhase := partitionAccountsForScript(spec.Key, a.cfg.LxxfMainRef, accounts)
	if len(lastPhase) > 0 {
		log.Printf("[scripts] starting scheduled batch %s (%s) for %d eligible account(s): %d scout(s) first, %d locked main account(s) last",
			spec.Key, spec.Name, len(accounts), len(firstPhase), len(lastPhase))
	} else {
		log.Printf("[scripts] starting scheduled batch %s (%s) for %d eligible account(s)",
			spec.Key, spec.Name, len(accounts))
	}

	runPhase := func(phaseAccounts []store.WechatAccount) {
		sem := make(chan struct{}, 2)
		var wg sync.WaitGroup
		for idx, acc := range phaseAccounts {
			if ctx.Err() != nil {
				break
			}
			if idx > 0 {
				select {
				case <-ctx.Done():
					break
				case <-time.After(3 * time.Second):
				}
				if ctx.Err() != nil {
					break
				}
			}
			accountCopy := acc
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()

				runTimeout := time.Duration(spec.TimeoutSec+45) * time.Second
				runCtx, cancel := context.WithTimeout(ctx, runTimeout)
				defer cancel()

				entry := a.callScriptRunner(runCtx, spec, &accountCopy)
				if err := a.db.RecordScriptRunLog(ctx, entry); err != nil {
					log.Printf("[scripts] record run log failed (%s account=%d): %v", spec.Key, accountCopy.ID, err)
				}
			}()
		}
		wg.Wait()
	}

	runPhase(firstPhase)
	if len(lastPhase) > 0 && ctx.Err() == nil {
		log.Printf("[scripts] %s: %d scout account(s) finished updating daily answer bank; launching %d locked main account(s) last",
			spec.Key, len(firstPhase), len(lastPhase))
		runPhase(lastPhase)
	}
	log.Printf("[scripts] finished batch %s (%s)", spec.Key, spec.Name)

	if pushImmediate && ctx.Err() == nil {
		flushCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		a.flushScriptDigests(flushCtx)
	}
}

type remoteScriptRunRequest struct {
	ScriptKey string `json:"script_key"`
	YYBServer string `json:"yyb_server"`
	Ref       string `json:"ref"`
	Timeout   int    `json:"timeout,omitempty"`
}

type remoteScriptRunResponse struct {
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Detail     string `json:"detail,omitempty"`
	ExitCode   int    `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

func (a *App) callScriptRunner(ctx context.Context, spec ScriptSpec, acc *store.WechatAccount) store.ScriptRunLog {
	started := time.Now().Unix()
	t0 := time.Now()
	logEntry := store.ScriptRunLog{
		WechatAccountID: acc.ID,
		ScriptKey:       spec.Key,
		Status:          "error",
		StartedAt:       started,
		FinishedAt:      started,
	}

	runnerURL, err := validatedAutopostURL(a.cfg.AutopostURL)
	if err != nil {
		logEntry.Summary = "执行器地址配置无效（AUTORPOST_URL）"
		logEntry.Detail = err.Error()
		logEntry.FinishedAt = time.Now().Unix()
		logEntry.DurationMS = time.Since(t0).Milliseconds()
		return logEntry
	}

	yybServer := strings.TrimSpace(a.cfg.WebDomain)
	if yybServer == "" {
		yybServer = fmt.Sprintf("http://127.0.0.1:%d", a.cfg.ListenPort)
	}

	reqBody := remoteScriptRunRequest{
		ScriptKey: spec.Key,
		YYBServer: yybServer,
		Ref:       acc.OpenID,
		Timeout:   spec.TimeoutSec,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	runnerURL.Path = strings.TrimRight(runnerURL.Path, "/") + "/api/scripts/run"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, runnerURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		logEntry.Summary = "构建执行请求失败"
		logEntry.Detail = err.Error()
		logEntry.FinishedAt = time.Now().Unix()
		logEntry.DurationMS = time.Since(t0).Milliseconds()
		return logEntry
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.cfg.AutopostToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.cfg.AutopostToken)
	}
	if a.cfg.APIToken != "" {
		httpReq.Header.Set("X-YYB-API-Token", a.cfg.APIToken)
	}

	client := &http.Client{Timeout: time.Duration(spec.TimeoutSec+40) * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		logEntry.Summary = "连接脚本执行器失败"
		logEntry.Detail = err.Error()
		logEntry.FinishedAt = time.Now().Unix()
		logEntry.DurationMS = time.Since(t0).Milliseconds()
		return logEntry
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))

	var parsed remoteScriptRunResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		logEntry.Summary = fmt.Sprintf("执行器返回异常 (HTTP %d)", resp.StatusCode)
		logEntry.Detail = string(raw)
		logEntry.FinishedAt = time.Now().Unix()
		logEntry.DurationMS = time.Since(t0).Milliseconds()
		return logEntry
	}

	if resp.StatusCode != http.StatusOK {
		logEntry.Status = "error"
		logEntry.Summary = strings.TrimSpace(parsed.Message)
		if logEntry.Summary == "" {
			logEntry.Summary = fmt.Sprintf("执行器返回 HTTP %d", resp.StatusCode)
		}
		logEntry.Detail = parsed.Detail
		logEntry.FinishedAt = time.Now().Unix()
		logEntry.DurationMS = time.Since(t0).Milliseconds()
		return logEntry
	}

	if parsed.Status == "ok" {
		logEntry.Status = "ok"
	} else {
		logEntry.Status = "error"
	}
	logEntry.Summary = strings.TrimSpace(parsed.Summary)
	if logEntry.Summary == "" {
		logEntry.Summary = strings.TrimSpace(parsed.Message)
	}
	if logEntry.Summary == "" {
		if logEntry.Status == "ok" {
			logEntry.Summary = "定时任务执行完成"
		} else {
			logEntry.Summary = "执行失败"
		}
	}
	logEntry.Detail = parsed.Detail
	if parsed.StartedAt > 0 {
		logEntry.StartedAt = parsed.StartedAt
	}
	if parsed.FinishedAt > 0 {
		logEntry.FinishedAt = parsed.FinishedAt
	} else {
		logEntry.FinishedAt = time.Now().Unix()
	}
	if parsed.DurationMS > 0 {
		logEntry.DurationMS = parsed.DurationMS
	} else {
		logEntry.DurationMS = time.Since(t0).Milliseconds()
	}
	return logEntry
}

// ── WxPusher Aggregated Digest Builder & Dispatcher ──

func (a *App) buildScriptDigestMessage(acc *store.WechatAccount, logs []store.ScriptRunLog) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	okCount, errCount := 0, 0
	for _, r := range logs {
		if r.Status == "ok" {
			okCount++
		} else {
			errCount++
		}
	}
	nowBJ := time.Now().In(scriptBeijingTZ).Format("2006-01-02 15:04")
	summary = fmt.Sprintf("【小程序定时任务汇总】共 %d 项：成功 %d / 异常 %d", len(logs), okCount, errCount)

	badgeBg, badgeBorder, badgeColor, badgeText := "rgba(16,185,129,0.15)", "rgba(16,185,129,0.35)", "#10b981", "全部完成"
	if errCount > 0 && okCount > 0 {
		badgeBg, badgeBorder, badgeColor, badgeText = "rgba(245,158,11,0.16)", "rgba(245,158,11,0.38)", "#d97706", "部分异常"
	} else if errCount > 0 {
		badgeBg, badgeBorder, badgeColor, badgeText = "rgba(239,68,68,0.15)", "rgba(239,68,68,0.35)", "#ef4444", "执行异常"
	}

	var b strings.Builder
	b.WriteString(`<style>.yyb-wxp-card{color-scheme:light dark}@media (prefers-color-scheme:dark){.yyb-wxp-card{background:rgba(255,255,255,0.05)!important;border-color:rgba(255,255,255,0.14)!important;color:#e5e7eb!important}.yyb-wxp-box{background:rgba(255,255,255,0.06)!important;border-color:rgba(255,255,255,0.12)!important}}</style>`)
	b.WriteString(`<div class="yyb-wxp-card" style="box-sizing:border-box;max-width:100%;margin:0 auto;padding:18px 16px;border-radius:12px;border:1px solid rgba(127,127,127,0.22);background:rgba(127,127,127,0.05);color:inherit;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;line-height:1.65;font-size:14px;">`)
	b.WriteString(`<div style="margin-bottom:10px;"><span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:` + badgeBg + `;border:1px solid ` + badgeBorder + `;color:` + badgeColor + `;">` + html.EscapeString(badgeText) + `</span></div>`)
	b.WriteString(`<div style="font-size:17px;font-weight:700;margin-bottom:10px;">微信小程序定时任务执行汇总</div>`)
	b.WriteString(`<div class="yyb-wxp-box" style="background:rgba(127,127,127,0.08);border:1px solid rgba(127,127,127,0.15);border-radius:8px;padding:10px 12px;margin-bottom:12px;font-size:13px;">`)
	b.WriteString(`<div><span style="opacity:0.7;">微信账号：</span><strong>` + html.EscapeString(wxMasked) + `</strong></div>`)
	b.WriteString(`<div><span style="opacity:0.7;">汇总时间：</span><strong>` + html.EscapeString(nowBJ) + `</strong></div>`)
	b.WriteString(`<div><span style="opacity:0.7;">执行统计：</span><strong>共 ` + strconv.Itoa(len(logs)) + ` 项（成功 ` + strconv.Itoa(okCount) + ` / 异常 ` + strconv.Itoa(errCount) + `）</strong></div>`)
	b.WriteString(`</div>`)

	for _, r := range logs {
		icon := "✅"
		stColor := "#10b981"
		if r.Status != "ok" {
			icon = "❌"
			stColor = "#ef4444"
		}
		tStr := time.Unix(r.FinishedAt, 0).In(scriptBeijingTZ).Format("15:04")
		name := scriptNameForKey(r.ScriptKey)
		msg := strings.TrimSpace(r.Summary)
		if msg == "" {
			msg = "执行完成"
		}
		b.WriteString(`<div class="yyb-wxp-box" style="background:rgba(127,127,127,0.06);border:1px solid rgba(127,127,127,0.14);border-radius:8px;padding:10px 12px;margin-bottom:8px;">`)
		b.WriteString(`<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;"><strong style="color:` + stColor + `;">` + icon + ` ` + html.EscapeString(name) + `</strong><span style="font-size:12px;opacity:0.65;">` + html.EscapeString(tStr) + `</span></div>`)
		b.WriteString(`<div style="font-size:13px;opacity:0.9;word-break:break-word;">` + html.EscapeString(msg) + `</div>`)
		b.WriteString(`</div>`)
	}

	myURL := a.publicWebURL("/my")
	if myURL != "" {
		escURL := html.EscapeString(myURL)
		b.WriteString(`<div style="margin-top:12px;"><a href="` + escURL + `" target="_blank" rel="noopener noreferrer" style="display:block;box-sizing:border-box;width:100%;text-align:center;padding:10px 16px;border-radius:8px;background:#2563eb;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;">前往我的账号中心管理订阅脚本</a></div>`)
	}
	b.WriteString(`</div>`)
	return summary, b.String(), myURL
}

func (a *App) flushScriptDigests(ctx context.Context) (pushedAccounts int, skippedAccounts int, failedAccounts int) {
	unpushed, err := a.db.ListUnpushedScriptRunLogs(ctx)
	if err != nil {
		log.Printf("[scripts] list unpushed digest logs failed: %v", err)
		return 0, 0, 0
	}
	if len(unpushed) == 0 {
		return 0, 0, 0
	}

	byAcc := map[int64][]store.ScriptRunLog{}
	var accOrder []int64
	for _, r := range unpushed {
		if _, ok := byAcc[r.WechatAccountID]; !ok {
			accOrder = append(accOrder, r.WechatAccountID)
		}
		byAcc[r.WechatAccountID] = append(byAcc[r.WechatAccountID], r)
	}

	now := time.Now().Unix()
	for _, accID := range accOrder {
		if ctx.Err() != nil {
			break
		}
		logs := byAcc[accID]
		ids := make([]int64, 0, len(logs))
		for _, r := range logs {
			ids = append(ids, r.ID)
		}

		if !a.wxPusherConfigured() {
			_ = a.db.MarkScriptRunLogsPushed(ctx, ids)
			skippedAccounts++
			continue
		}
		binding, bErr := a.db.GetWxPusherBinding(ctx, accID)
		if bErr != nil || binding == nil || strings.TrimSpace(binding.WxPusherUID) == "" {
			_ = a.db.MarkScriptRunLogsPushed(ctx, ids)
			skippedAccounts++
			continue
		}
		acc, aErr := a.db.GetAccount(ctx, accID)
		if aErr != nil || acc == nil {
			_ = a.db.MarkScriptRunLogsPushed(ctx, ids)
			skippedAccounts++
			continue
		}

		// Keep only the latest entry per script key within this digest window so the card stays concise.
		latestByKey := map[string]store.ScriptRunLog{}
		var keyOrder []string
		for _, r := range logs {
			if _, ok := latestByKey[r.ScriptKey]; !ok {
				keyOrder = append(keyOrder, r.ScriptKey)
			}
			latestByKey[r.ScriptKey] = r
		}
		compactLogs := make([]store.ScriptRunLog, 0, len(keyOrder))
		for _, k := range keyOrder {
			compactLogs = append(compactLogs, latestByKey[k])
		}

		sum, body, target := a.buildScriptDigestMessage(acc, compactLogs)
		if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, target); err != nil {
			log.Printf("[scripts] WxPusher digest push for account %d failed: %v", accID, err)
			// Expire very old (>24h) logs so transient errors don't keep retrying indefinitely.
			var staleIDs []int64
			for _, r := range logs {
				if now-r.FinishedAt > 86400 {
					staleIDs = append(staleIDs, r.ID)
				}
			}
			if len(staleIDs) > 0 {
				_ = a.db.MarkScriptRunLogsPushed(ctx, staleIDs)
			}
			failedAccounts++
			continue
		}
		_ = a.db.MarkScriptRunLogsPushed(ctx, ids)
		pushedAccounts++
		log.Printf("[scripts] pushed WxPusher digest (%d scripts) to account %d (%s)",
			len(compactLogs), accID, store.MaskWxPusherUID(binding.WxPusherUID))
	}
	return pushedAccounts, skippedAccounts, failedAccounts
}

func (a *App) buildGzhRenewReminderMessage(acc *store.WechatAccount, info store.GzhBindingInfo) (summary, htmlBody, targetURL string) {
	wxMasked := maskDisplayName(deref(acc.Nickname))
	if wxMasked == "" {
		wxMasked = maskDisplayName(acc.OpenID)
	}
	expStr := time.Unix(info.ExpireAt, 0).In(scriptBeijingTZ).Format("2006-01-02 15:04")
	now := time.Now().Unix()
	statusLabel := "即将到期"
	title := fmt.Sprintf("「%s」关注验证即将到期", a.cfg.WxGzhName)
	summary = fmt.Sprintf("【续期提醒】「%s」验证即将到期，发送「yyb 续期」秒续 %d 天", a.cfg.WxGzhName, a.cfg.WxBindTTLDays)
	if info.Expired || info.ExpireAt <= now {
		statusLabel = "已到期暂停"
		title = fmt.Sprintf("「%s」关注验证已到期，定时任务已暂停", a.cfg.WxGzhName)
		summary = fmt.Sprintf("【任务暂停提醒】「%s」验证已到期，发送「yyb 续期」立刻恢复", a.cfg.WxGzhName)
	}
	note := fmt.Sprintf(
		"为确保持续关注，验证每 %d 天需复验一次。无需打开网页、无需重新抄写 6 位绑定码，只需打开「%s」微信公众号对话窗口，直接发送「yyb 续期」即可立即延长 %d 天！您已勾选的所有小程序任务配置均已完整保留，不会丢失。",
		a.cfg.WxBindTTLDays, a.cfg.WxGzhName, a.cfg.WxBindTTLDays,
	)
	myURL := a.publicWebURL("/my")
	htmlBody = buildWxPusherCardHTML(
		"rgba(245,158,11,0.16)", "rgba(245,158,11,0.38)", "#d97706", statusLabel,
		title,
		[][2]string{
			{"微信账号", wxMasked},
			{"验证公众号", a.cfg.WxGzhName},
			{"到期时间", expStr},
			{"续期指令", "在公众号直接发送：yyb 续期"},
		},
		note,
		"查看我的账号中心",
		myURL,
	)
	return summary, htmlBody, myURL
}

func (a *App) checkExpiringGzhBindings(ctx context.Context) {
	ttlSec := a.gzhBindTTLSeconds()
	if ttlSec <= 0 || !a.wxPusherConfigured() {
		return
	}
	const warnBeforeSec = 3 * 86400 // Remind 3 days before expiry
	expiring, err := a.db.ListExpiringGzhBindings(ctx, ttlSec, warnBeforeSec)
	if err != nil {
		log.Printf("[scripts] check expiring GZH bindings failed: %v", err)
		return
	}
	now := time.Now().Unix()
	for _, item := range expiring {
		if ctx.Err() != nil {
			break
		}
		binding, err := a.db.GetWxPusherBinding(ctx, item.Account.ID)
		if err != nil || binding == nil || strings.TrimSpace(binding.WxPusherUID) == "" {
			continue
		}
		sum, body, target := a.buildGzhRenewReminderMessage(&item.Account, item.Binding)
		if err := a.sendWxPusherMessage(ctx, []string{binding.WxPusherUID}, sum, body, target); err != nil {
			log.Printf("[scripts] GZH renew reminder push for account %d failed: %v", item.Account.ID, err)
			continue
		}
		_ = a.db.MarkGzhBindingReminded(ctx, item.Account.ID, now)
		log.Printf("[scripts] pushed GZH %d-day renew reminder to account %d", a.cfg.WxBindTTLDays, item.Account.ID)
	}
}

// ── User HTTP Handler: GET / PUT / POST /api/my/scripts (NO manual run endpoint) ──

func (a *App) handleMyScripts(w http.ResponseWriter, r *http.Request) {
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		gzhInfo, _ := a.db.GetGzhBindingInfo(ctx, acc.ID, a.gzhBindTTLSeconds())
		bindCode := ""
		if !gzhInfo.Active {
			if c, err := a.db.GetPendingBindCode(ctx, acc.ID); err == nil {
				bindCode = c
			}
		}
		wxpBound := false
		if b, err := a.db.GetWxPusherBinding(ctx, acc.ID); err == nil && b != nil && b.WxPusherUID != "" {
			wxpBound = true
		}
		prefs, _ := a.db.GetUserScriptPrefs(ctx, acc.ID)
		disabledMap, _ := a.db.GetGlobalDisabledScripts(ctx)
		latestRuns, _ := a.db.GetLatestScriptRunsForAccount(ctx, acc.ID)
		_, _, summaryLabel := parseSummarySchedule(a.cfg.ScriptSummaryTimes)

		items := make([]map[string]any, 0, len(scriptCatalog))
		enabledCount := 0
		for _, spec := range scriptCatalog {
			en := prefs[spec.Key]
			if en {
				enabledCount++
			}
			entry := map[string]any{
				"key":             spec.Key,
				"name":            spec.Name,
				"description":     spec.Description,
				"cron_desc":       spec.CronDesc,
				"requires_phone":  spec.RequiresPhone,
				"global_disabled": disabledMap[spec.Key],
				"enabled":         en,
			}
			if en {
				if run, hasRun := latestRuns[spec.Key]; hasRun {
					entry["last_run"] = map[string]any{
						"status":      run.Status,
						"summary":     run.Summary,
						"duration_ms": run.DurationMS,
						"finished_at": run.FinishedAt,
					}
				}
			}
			items = append(items, entry)
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"gzh_bound":           gzhInfo.Active,
			"gzh_expired":         gzhInfo.Expired,
			"gzh_unsubscribed":    gzhInfo.Unsubscribed,
			"gzh_unsubscribed_at": gzhInfo.UnsubscribedAt,
			"gzh_ever_bound":      gzhInfo.EverBound,
			"gzh_realtime_proxy":  a.wxMpProxyEnabled(),
			"gzh_bound_at":        gzhInfo.BoundAt,
			"gzh_expire_at":       gzhInfo.ExpireAt,
			"gzh_ttl_days":        a.cfg.WxBindTTLDays,
			"gzh_openid_masked":   store.MaskWxPusherUID(gzhInfo.GzhOpenID),
			"gzh_name":            a.cfg.WxGzhName,
			"gzh_link":            a.cfg.WxGzhLink,
			"bind_code":           bindCode,
			"wxpusher_bound":      wxpBound,
			"runner_configured":   strings.TrimSpace(a.cfg.AutopostURL) != "",
			"scheduler_enabled":   a.cfg.ScriptSchedulerEnabled,
			"summary_schedule":    summaryLabel,
			"enabled_count":       enabledCount,
			"scripts":             items,
		})

	case http.MethodPost, http.MethodPut:
		// Strict server-side enforcement of the "3DS电影" Official Account follow gate & TTL.
		gzhInfo, err := a.db.GetGzhBindingInfo(ctx, acc.ID, a.gzhBindTTLSeconds())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询公众号关注状态失败")
			return
		}
		if !gzhInfo.Active {
			if gzhInfo.Unsubscribed {
				writeError(w, http.StatusForbidden,
					fmt.Sprintf("检测到您已取消关注「%s」公众号（原勾选任务已保留），重新关注即可自动恢复", a.cfg.WxGzhName))
				return
			}
			if gzhInfo.Expired {
				writeError(w, http.StatusForbidden,
					fmt.Sprintf("「%s」公众号验证已到期（原勾选任务已保留），请在公众号发送「yyb 续期」后刷新页面即可恢复", a.cfg.WxGzhName))
				return
			}
			writeError(w, http.StatusForbidden,
				fmt.Sprintf("请先关注「%s」微信公众号并完成绑定码验证，方可选择微信小程序自动任务", a.cfg.WxGzhName))
			return
		}

		var body struct {
			EnabledKeys []string        `json:"enabled_keys"`
			Prefs       map[string]bool `json:"prefs"`
		}
		if err := decodeOptionalJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "无效的 JSON 请求")
			return
		}

		disabledMap, _ := a.db.GetGlobalDisabledScripts(ctx)
		nextPrefs := map[string]bool{}
		if body.Prefs != nil {
			for _, spec := range scriptCatalog {
				if val, exists := body.Prefs[spec.Key]; exists {
					if val && disabledMap[spec.Key] {
						nextPrefs[spec.Key] = false
					} else {
						nextPrefs[spec.Key] = val
					}
				}
			}
		} else {
			wanted := map[string]bool{}
			for _, k := range body.EnabledKeys {
				k = strings.ToLower(strings.TrimSpace(k))
				if _, valid := findScriptSpec(k); valid {
					wanted[k] = true
				}
			}
			for _, spec := range scriptCatalog {
				if wanted[spec.Key] && !disabledMap[spec.Key] {
					nextPrefs[spec.Key] = true
				} else {
					nextPrefs[spec.Key] = false
				}
			}
		}

		clearedLogs, err := a.db.SetUserScriptPrefsWithStats(ctx, acc.ID, nextPrefs)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "保存任务选择失败："+err.Error())
			return
		}
		enabledCount := 0
		for _, v := range nextPrefs {
			if v {
				enabledCount++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"enabled_count": enabledCount,
			"cleared_logs":  clearedLogs,
			"prefs":         nextPrefs,
		})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// ── Admin HTTP Handlers for Script Governance, Sync & Diagnostics ──

func (a *App) fetchRunnerCatalog(ctx context.Context) (map[string]any, error) {
	runnerURL, err := validatedAutopostURL(a.cfg.AutopostURL)
	if err != nil {
		return nil, err
	}
	runnerURL.Path = strings.TrimRight(runnerURL.Path, "/") + "/api/scripts/catalog"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, runnerURL.String(), nil)
	if err != nil {
		return nil, err
	}
	if a.cfg.AutopostToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.AutopostToken)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("runner HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (a *App) handleAdminScripts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx := r.Context()
	disabledMap, _ := a.db.GetGlobalDisabledScripts(ctx)
	counts, _ := a.db.ListEnabledAccountCountsByScript(ctx, a.gzhBindTTLSeconds())
	_, _, summaryLabel := parseSummarySchedule(a.cfg.ScriptSummaryTimes)

	runnerOnline := false
	runnerErr := ""
	runnerScripts := map[string]map[string]any{}
	if strings.TrimSpace(a.cfg.AutopostURL) != "" {
		if cat, err := a.fetchRunnerCatalog(ctx); err != nil {
			runnerErr = err.Error()
		} else {
			runnerOnline = true
			if arr, ok := cat["scripts"].([]any); ok {
				for _, item := range arr {
					if m, ok := item.(map[string]any); ok {
						if k, ok := m["key"].(string); ok {
							runnerScripts[k] = m
						}
					}
				}
			}
		}
	}

	items := make([]map[string]any, 0, len(scriptCatalog))
	for _, spec := range scriptCatalog {
		row := map[string]any{
			"key":             spec.Key,
			"name":            spec.Name,
			"filename":        spec.Filename,
			"app_id":          spec.AppID,
			"description":     spec.Description,
			"cron_desc":       spec.CronDesc,
			"requires_phone":  spec.RequiresPhone,
			"global_disabled": disabledMap[spec.Key],
			"enabled_users":   counts[spec.Key],
			"running":         a.isScriptRunning(spec.Key),
		}
		if rs, ok := runnerScripts[spec.Key]; ok {
			row["runner_available"] = rs["available"]
			row["runner_source"] = rs["source"]
			row["runner_sha256"] = rs["sha256"]
			row["missing_deps"] = rs["missing_deps"]
		}
		items = append(items, row)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"runner_configured": strings.TrimSpace(a.cfg.AutopostURL) != "",
		"runner_online":     runnerOnline,
		"runner_error":      runnerErr,
		"scheduler_enabled": a.cfg.ScriptSchedulerEnabled,
		"summary_schedule":  summaryLabel,
		"gzh_name":          a.cfg.WxGzhName,
		"mp_proxy_enabled":  a.wxMpProxyEnabled(),
		"mp_proxy_url":      a.publicWebURL("/api/wx/mp-proxy"),
		"gzh_ttl_days":      a.cfg.WxBindTTLDays,
		"scripts":           items,
	})
}

func (a *App) handleAdminScriptToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		ScriptKey string `json:"script_key"`
		Disabled  bool   `json:"disabled"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	spec, ok := findScriptSpec(body.ScriptKey)
	if !ok {
		writeError(w, http.StatusBadRequest, "不支持的脚本标识")
		return
	}
	disabledMap, err := a.db.GetGlobalDisabledScripts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Disabled {
		disabledMap[spec.Key] = true
	} else {
		delete(disabledMap, spec.Key)
	}
	if err := a.db.SetGlobalDisabledScripts(r.Context(), disabledMap); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"script_key": spec.Key,
		"disabled":   body.Disabled,
	})
}

func (a *App) handleAdminScriptsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	runnerURL, err := validatedAutopostURL(a.cfg.AutopostURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "未配置有效的 AUTORPOST_URL 执行器地址")
		return
	}
	runnerURL.Path = strings.TrimRight(runnerURL.Path, "/") + "/api/scripts/sync"
	syncCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(syncCtx, http.MethodPost, runnerURL.String(), bytes.NewReader([]byte(`{}`)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.cfg.AutopostToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.cfg.AutopostToken)
	}
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "连接脚本执行器同步失败："+err.Error())
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("执行器响应解析失败 (HTTP %d)", resp.StatusCode))
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("执行器返回 HTTP %d", resp.StatusCode))
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

// handleAdminScriptRun allows ONLY admins to trigger an immediate test run of a whitelisted script.
func (a *App) handleAdminScriptRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		ScriptKey  string `json:"script_key"`
		PushDigest bool   `json:"push_digest"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	spec, ok := findScriptSpec(body.ScriptKey)
	if !ok {
		writeError(w, http.StatusBadRequest, "不支持的脚本标识")
		return
	}
	if strings.TrimSpace(a.cfg.AutopostURL) == "" {
		writeError(w, http.StatusBadRequest, "未配置 AUTORPOST_URL 脚本执行器地址")
		return
	}
	if a.isScriptRunning(spec.Key) {
		writeError(w, http.StatusConflict, "该脚本正在执行中，请稍候")
		return
	}
	go a.executeScheduledScript(context.Background(), spec, body.PushDigest)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"script_key": spec.Key,
		"message":    fmt.Sprintf("已启动「%s」后台批次任务", spec.Name),
	})
}

func (a *App) handleAdminFlushDigest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pushed, skipped, failed := a.flushScriptDigests(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"pushed":  pushed,
		"skipped": skipped,
		"failed":  failed,
	})
}

func (a *App) handleAdminUnbindGzh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Ref string `json:"ref"`
		ID  int64  `json:"id"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	var acc *store.WechatAccount
	var err error
	if body.ID > 0 {
		acc, err = a.db.GetAccount(r.Context(), body.ID)
	} else if strings.TrimSpace(body.Ref) != "" {
		acc, err = a.db.ResolveAccount(r.Context(), body.Ref)
	}
	if err != nil || acc == nil {
		writeError(w, http.StatusNotFound, "账号不存在")
		return
	}
	if err := a.db.UnbindWxByAccount(r.Context(), acc.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account_id": acc.ID})
}

// purgeRemoteRunnerAccountAsync asks jdback-main (best-effort) to delete per-account script
// cache files and in-memory cookie/channel caches when an account is permanently deleted.
func (a *App) purgeRemoteRunnerAccountAsync(ref string) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.TrimSpace(a.cfg.AutopostURL) == "" {
		return
	}
	runnerURL, err := validatedAutopostURL(a.cfg.AutopostURL)
	if err != nil {
		return
	}
	yybServer := strings.TrimSpace(a.cfg.WebDomain)
	if yybServer == "" {
		yybServer = fmt.Sprintf("http://127.0.0.1:%d", a.cfg.ListenPort)
	}
	runnerURL.Path = strings.TrimRight(runnerURL.Path, "/") + "/api/scripts/purge-account"
	bodyBytes, _ := json.Marshal(map[string]string{
		"yyb_server": yybServer,
		"ref":        ref,
	})
	go func(targetURL string, payload []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if a.cfg.AutopostToken != "" {
			req.Header.Set("Authorization", "Bearer "+a.cfg.AutopostToken)
		}
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[scripts] remote purge for ref=%s failed (non-fatal): %v", store.MaskWxPusherUID(ref), err)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}(runnerURL.String(), bodyBytes)
}
