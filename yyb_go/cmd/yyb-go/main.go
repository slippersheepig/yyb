package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"yyb_go/internal/httpapi"
	"yyb_go/internal/tgbot"
)

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvDurationDefault(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	log.Printf("[main] invalid %s=%q, using default %s", key, v, def)
	return def
}

func parseAllowedIPs(s string) []string {
	if s == "" {
		return nil
	}
	var ips []string
	for _, ip := range strings.Split(s, ",") {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			ips = append(ips, ip)
		}
	}
	return ips
}

// parseAdminIDs parses a comma-separated list of Telegram user IDs.
// Example: "123456789,987654321"
func parseAdminIDs(s string) []int64 {
	if s == "" {
		return nil
	}
	var ids []int64
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			log.Printf("[main] invalid TG_ADMIN_IDS entry %q: %v", part, err)
			continue
		}
		ids = append(ids, id)
	}
	return ids
}

func main() {
	host := flag.String("host", "127.0.0.1", "listen host")
	port := flag.Int("port", 8000, "listen port")
	resourceRoot := flag.String("resource-root", filepath.Join(".", "resource"), "runtime resource directory")
	dbFilename := flag.String("db", httpapi.DefaultDBFilename, "SQLite database filename under resource/db")
	tcpProxy := flag.String("tcp-proxy", getEnvDefault("YYB_TCP_PROXY", ""), "optional TCP proxy: socks5://[user:pass@]host:port or http-connect://[user:pass@]host:port")
	flag.Parse()

	fallbackDirect := true
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_TCP_PROXY_FALLBACK_DIRECT"))); raw == "0" || raw == "false" || raw == "no" || raw == "off" {
		fallbackDirect = false
	}

	disableH5A8KeyFallback := false
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_H5_A8KEY_FALLBACK"))); raw == "0" || raw == "false" || raw == "no" || raw == "off" {
		disableH5A8KeyFallback = true
	}

	scriptSchedulerEnabled := true
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_SCRIPT_SCHEDULER_ENABLED"))); raw == "0" || raw == "false" || raw == "no" || raw == "off" {
		scriptSchedulerEnabled = false
	}

	wxMpUpstreamURL := strings.TrimSpace(os.Getenv("YYB_WX_MP_UPSTREAM_URL"))
	wxMpToken := strings.TrimSpace(os.Getenv("YYB_WX_MP_TOKEN"))
	wxMpAESKey := strings.TrimSpace(os.Getenv("YYB_WX_MP_AES_KEY"))
	wxMpAppID := strings.TrimSpace(os.Getenv("YYB_WX_MP_APPID"))

	// When transparent WeChat MP proxy / official callback is active, we receive real-time
	// unsubscribe events natively, so default TTL is 0 (permanent while subscribed, zero friction!).
	// Without proxy, default to 30-day periodic re-verification unless explicitly overridden.
	wxBindTTLDays := 30
	if wxMpUpstreamURL != "" || wxMpToken != "" {
		wxBindTTLDays = 0
	}
	if raw := strings.TrimSpace(os.Getenv("YYB_WX_BIND_TTL_DAYS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			wxBindTTLDays = n
		} else {
			log.Printf("[main] invalid YYB_WX_BIND_TTL_DAYS=%q, using default %d", raw, wxBindTTLDays)
		}
	}

	cfg := httpapi.Config{
		ResourceRoot:           *resourceRoot,
		DBFilename:             *dbFilename,
		TCPProxy:               *tcpProxy,
		TCPProxyFallbackDirect: fallbackDirect,
		DisableH5A8KeyFallback: disableH5A8KeyFallback,
		SessionTTL:             getEnvDurationDefault("YYB_SESSION_TTL", 7*24*time.Hour),
		KeepAliveInterval:      getEnvDurationDefault("YYB_KEEPALIVE_INTERVAL", 2*time.Minute),
		KeepAliveAhead:         getEnvDurationDefault("YYB_KEEPALIVE_AHEAD", 5*time.Minute),
		AppstorePingInterval:   getEnvDurationDefault("YYB_APPSTORE_PING_INTERVAL", 300*time.Second),
		AppstorePingTimeout:    getEnvDurationDefault("YYB_APPSTORE_PING_TIMEOUT", 15*time.Second),
		CORSAllowOrigins:       os.Getenv("YYB_CORS_ALLOW_ORIGINS"),
		RequestTimeout:         8 * time.Second,
		AvatarTimeout:     10 * time.Second,
		ScanTimeout:       180 * time.Second,
		QRSessionTTL:      getEnvDurationDefault("YYB_QR_SESSION_TTL", 10*time.Minute),
		APIToken:          os.Getenv("YYB_API_TOKEN"),
		AllowedIPs:        parseAllowedIPs(os.Getenv("YYB_ALLOWED_IPS")),
		TGBotToken:        os.Getenv("TG_BOT_TOKEN"),
		TGAdminIDs:        parseAdminIDs(os.Getenv("TG_ADMIN_IDS")),
		WebUser:           os.Getenv("YYB_WEB_USER"),
		WebPass:           os.Getenv("YYB_WEB_PASS"),
		WxGzhLink:              getEnvDefault("YYB_WX_GZH_LINK", "/static/gzh.png"),
		WxGzhName:              getEnvDefault("YYB_WX_GZH_NAME", "3DS电影"),
		WxBindSecret:           strings.TrimSpace(os.Getenv("YYB_WX_BIND_SECRET")),
		WxBindTTLDays:          wxBindTTLDays,
		WxMpUpstreamURL:        wxMpUpstreamURL,
		WxMpToken:              wxMpToken,
		WxMpAESKey:             wxMpAESKey,
		WxMpAppID:              wxMpAppID,
		ScriptSchedulerEnabled: scriptSchedulerEnabled,
		ScriptSummaryTimes:     getEnvDefault("YYB_SCRIPT_SUMMARY_TIMES", "09:15,13:00,23:45"),
		LxxfMainRef:            strings.TrimSpace(getEnvDefault("YYB_LXXF_MAIN_REF", os.Getenv("LXXF_MAIN_REF"))),
		WxPusherAppToken:       strings.TrimSpace(os.Getenv("WXPUSHER_APP_TOKEN")),
		WxPusherAppName:   getEnvDefault("WXPUSHER_APP_NAME", "YYB 消息通知"),
		WxPusherBaseURL:   strings.TrimRight(getEnvDefault("WXPUSHER_BASE_URL", "https://wxpusher.zjiecode.com"), "/"),
		AutopostURL:       os.Getenv("AUTORPOST_URL"),
		AutopostToken:     os.Getenv("AUTORPOST_TOKEN"),
		WebDomain:         os.Getenv("YYB_WEB_DOMAIN"),
		ListenPort:        *port,
	}

	app, err := httpapi.NewApp(cfg)
	if err != nil {
		log.Fatalf("init app: %v", err)
	}
	defer app.Close()

	// Start Telegram bot if configured.
	var bot *tgbot.Bot
	if cfg.TGBotToken != "" && len(cfg.TGAdminIDs) > 0 {
		bot = tgbot.New(tgbot.Config{
			Token:    cfg.TGBotToken,
			AdminIDs: cfg.TGAdminIDs,
		}, app.DB())
		if bot != nil {
			app.SetTelegramBot(bot)
			bot.Start(context.Background())
			defer bot.Stop()
			log.Printf("[main] Telegram bot started with %d admin(s)", len(cfg.TGAdminIDs))
		}
	} else {
		log.Println("[main] Telegram bot not configured (TG_BOT_TOKEN / TG_ADMIN_IDS not set)")
	}

	addr := fmt.Sprintf("%s:%d", *host, *port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Start background auto-refresh for credential renewal & scheduled MiniProgram scripts.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	go app.StartAutoRefresh(bgCtx)
	go app.StartScriptScheduler(bgCtx)

	go func() {
		log.Printf("YYB Go service listening on http://%s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	bgCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
