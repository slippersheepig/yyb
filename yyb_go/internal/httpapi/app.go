package httpapi

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	httpSwagger "github.com/swaggo/http-swagger/v2"

	"yyb_go/internal/gameassist"
	"yyb_go/internal/pcmgr"
	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
	"yyb_go/internal/tgbot"
)

type Config struct {
	ResourceRoot           string
	DBFilename             string
	TCPProxy               string
	TCPProxyFallbackDirect bool
	DisableH5A8KeyFallback bool
	SessionTTL             time.Duration
	KeepAliveInterval      time.Duration
	KeepAliveAhead         time.Duration
	AppstorePingInterval   time.Duration
	AppstorePingTimeout    time.Duration
	CORSAllowOrigins       string
	RequestTimeout         time.Duration
	AvatarTimeout          time.Duration
	ScanTimeout            time.Duration
	QRSessionTTL           time.Duration
	APIToken               string
	AllowedIPs             []string
	TGBotToken             string
	TGAdminIDs             []int64
	WebUser                string
	WebPass                string
	WxGzhLink              string
	WxGzhName              string
	WxBindSecret           string
	WxBindTTLDays          int
	WxMpUpstreamURL        string
	WxMpToken              string
	WxMpAESKey             string
	WxMpAppID              string
	ScriptSchedulerEnabled bool
	ScriptSummaryTimes     string
	LxxfMainRef            string
	WxPusherAppToken       string
	WxPusherAppName        string
	WxPusherBaseURL        string
	AutopostURL            string
	AutopostToken          string
	WebDomain              string
	ListenPort             int
}

type App struct {
	cfg       Config
	resources resources
	db        *store.DB
	pool      *protocol.Pool
	qr        *qr.Client
	tgBot     *tgbot.Bot
	webAuth   *WebSessionManager
	wxpSecret string
	codeBurst *codeBurstLimiter

	mu                     sync.Mutex
	qrSessions             map[string]*qr.Session
	qrSessionTargetAccount map[string]int64
	rejectedAccountDevices map[int64]string
	ualFailUntil           map[int64]time.Time
	nativeFailUntil        map[int64]time.Time
	wxpSessions            map[int64]*wxPusherQRSession
	wxpLastTest            map[int64]time.Time
	runningScripts         map[string]bool

	accountOpLocksMu sync.Mutex
	accountOpLocks   map[int64]chan struct{}

	renewalFailMu    sync.Mutex
	renewalFailSince map[int64]time.Time
	renewalNotified  map[int64]bool
	renewalSending   map[int64]bool
}

const (
	renewalFailureNotifyAfter = 30 * time.Minute
	nativeKeepAliveBackoff    = 15 * time.Minute
)

var swaggerDocsHandler = httpSwagger.Handler(
	httpSwagger.URL("/openapi.json"),
	httpSwagger.DocExpansion("list"),
	httpSwagger.DeepLinking(true),
	httpSwagger.DefaultModelsExpandDepth(httpSwagger.ShowModel),
)

func NewApp(cfg Config) (*App, error) {
	if cfg.ResourceRoot == "" {
		cfg.ResourceRoot = filepath.Join(".", "resource")
	}
	if cfg.DBFilename == "" {
		cfg.DBFilename = DefaultDBFilename
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 8 * time.Second
	}
	if cfg.AvatarTimeout == 0 {
		cfg.AvatarTimeout = 10 * time.Second
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 7 * 24 * time.Hour
	}
	if cfg.KeepAliveInterval == 0 {
		cfg.KeepAliveInterval = 2 * time.Minute
	}
	if cfg.KeepAliveAhead == 0 {
		cfg.KeepAliveAhead = 5 * time.Minute
	}
	if cfg.QRSessionTTL == 0 {
		cfg.QRSessionTTL = 10 * time.Minute
	}
	if cfg.CORSAllowOrigins == "" {
		cfg.CORSAllowOrigins = os.Getenv("YYB_CORS_ALLOW_ORIGINS")
	}
	qr.ConfigureAppstoreSubscription(cfg.AppstorePingInterval, cfg.AppstorePingTimeout)

	res, err := ensureResources(cfg.ResourceRoot)
	if err != nil {
		return nil, err
	}
	dbPath, err := prepareDBPath(res.DB, cfg.DBFilename)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	poolCfg := protocol.DefaultConfig()
	poolCfg.SessionTTL = cfg.SessionTTL
	poolCfg.ShortlinkTimeout = cfg.RequestTimeout
	poolCfg.TCPProxy = cfg.TCPProxy
	if cfg.TCPProxy != "" {
		poolCfg.TCPProxyFallbackDirect = cfg.TCPProxyFallbackDirect
	}
	poolCfg.DisableH5A8KeyFallback = cfg.DisableH5A8KeyFallback
	pool := protocol.NewPool(poolCfg, db)
	qrClient, qrErr := qr.NewClientWithProxyFallback(cfg.RequestTimeout, cfg.TCPProxy, poolCfg.TCPProxyFallbackDirect)
	if qrErr != nil {
		_ = db.Close()
		return nil, qrErr
	}
	webAuth := NewWebSessionManager(cfg.WebUser, cfg.WebPass)
	wxpSecret, _ := db.EnsureDeviceSeed(context.Background())
	return &App{
		cfg:                    cfg,
		resources:              res,
		db:                     db,
		pool:                   pool,
		qr:                     qrClient,
		codeBurst:              newCodeBurstLimiterFromEnv(),
		qrSessions:             map[string]*qr.Session{},
		qrSessionTargetAccount: map[string]int64{},
		rejectedAccountDevices: map[int64]string{},
		ualFailUntil:           map[int64]time.Time{},
		nativeFailUntil:        map[int64]time.Time{},
		wxpSessions:            map[int64]*wxPusherQRSession{},
		wxpLastTest:            map[int64]time.Time{},
		runningScripts:         map[string]bool{},
		accountOpLocks:         map[int64]chan struct{}{},
		renewalFailSince:       map[int64]time.Time{},
		renewalNotified:        map[int64]bool{},
		renewalSending:         map[int64]bool{},
		webAuth:                webAuth,
		wxpSecret:              wxpSecret,
	}, nil
}

func (a *App) StartAutoRefresh(ctx context.Context) {
	// Always reconcile resident Appstore/GameAssist device subscriptions every 30s.
	go a.runSubscriptionReconcileLoop(ctx)

	if a.cfg.KeepAliveInterval < 0 {
		log.Printf("[autoRefresh] disabled by configuration")
		return
	}
	interval := a.cfg.KeepAliveInterval
	if interval == 0 {
		interval = 2 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	select {
	case <-ctx.Done():
		return
	case <-time.After(10 * time.Second):
	}
	a.runAutoRefreshSafe(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.runAutoRefreshSafe(ctx)
		}
	}
}

func (a *App) runSubscriptionReconcileLoop(ctx context.Context) {
	a.runReconcileSafe(ctx)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.runReconcileSafe(ctx)
		}
	}
}

func (a *App) runReconcileSafe(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[deviceSubscribe] recovered panic: %v\n%s", r, string(debug.Stack()))
		}
	}()
	a.reconcileDeviceSubscriptions(ctx)
}

func (a *App) reconcileDeviceSubscriptions(ctx context.Context) {
	if a.db == nil {
		return
	}
	accounts, err := a.db.ListAccounts(ctx)
	if err != nil {
		return
	}
	realQimei := qr.RealAppstoreQimei36()
	desired := make([]qr.DesiredDeviceSubscription, 0, len(accounts))
	for _, acc := range accounts {
		if acc == nil || (acc.Status != nil && *acc.Status == "expired") {
			continue
		}
		ch := acc.ScanChannel()
		if ch != "appstore" && ch != "gameassist" {
			continue
		}
		guid, qimei := accountDeviceIdentity(acc)
		if strings.TrimSpace(guid) == "" || a.isRejectedAccountDevice(acc.ID, guid) {
			continue
		}
		if ch == "appstore" {
			if realQimei != "" {
				qimei = realQimei
			} else if qimei == "" || qr.IsLegacySharedAppstoreQimei36(qimei) || !qr.IsPCAppstoreQimei36(qimei) {
				continue
			}
		}
		desired = append(desired, qr.DesiredDeviceSubscription{
			Product:        ch,
			GUID:           guid,
			Qimei36:        qimei,
			ProxyValue:     a.cfg.TCPProxy,
			FallbackDirect: a.cfg.TCPProxyFallbackDirect,
		})
	}

	a.mu.Lock()
	keepKeys := make(map[string]struct{}, len(a.qrSessions))
	for _, sess := range a.qrSessions {
		if sess == nil || sess.Age() > a.cfg.QRSessionTTL || sess.HasAuthFailure() {
			continue
		}
		if key, ok := qr.DeviceSubscriptionKey(sess.Product, sess.ClientGUID); ok {
			keepKeys[key] = struct{}{}
		}
	}
	a.mu.Unlock()

	qr.ReconcileDeviceSubscriptions(desired, keepKeys)
}

func (a *App) runAutoRefreshSafe(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[autoRefresh] recovered panic: %v\n%s", r, string(debug.Stack()))
		}
	}()
	a.autoRefreshAll(ctx)
}

func (a *App) isUALBackedOff(accountID int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.ualFailUntil[accountID]
	return ok && time.Now().Before(until)
}

func (a *App) setUALBackoff(accountID int64, d time.Duration) {
	a.mu.Lock()
	a.ualFailUntil[accountID] = time.Now().Add(d)
	a.mu.Unlock()
}

func (a *App) clearUALBackoff(accountID int64) {
	a.mu.Lock()
	delete(a.ualFailUntil, accountID)
	a.mu.Unlock()
}

func (a *App) isNativeBackedOff(accountID int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.nativeFailUntil[accountID]
	if !ok {
		return false
	}
	if !time.Now().Before(until) {
		delete(a.nativeFailUntil, accountID)
		return false
	}
	return true
}

func (a *App) setNativeBackoff(accountID int64, d time.Duration) {
	a.mu.Lock()
	a.nativeFailUntil[accountID] = time.Now().Add(d)
	a.mu.Unlock()
}

func (a *App) clearNativeBackoff(accountID int64) {
	a.mu.Lock()
	delete(a.nativeFailUntil, accountID)
	a.mu.Unlock()
}

func (a *App) accountOpLockFor(accountID int64) chan struct{} {
	if accountID <= 0 {
		return make(chan struct{}, 1)
	}
	a.accountOpLocksMu.Lock()
	defer a.accountOpLocksMu.Unlock()
	if ch, ok := a.accountOpLocks[accountID]; ok {
		return ch
	}
	ch := make(chan struct{}, 1)
	a.accountOpLocks[accountID] = ch
	return ch
}

func (a *App) lockAccountOp(ctx context.Context, accountID int64) (func(), error) {
	ch := a.accountOpLockFor(accountID)
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// noteRenewalFailure records the start of a continuous background renewal outage
// without overwriting an earlier failure timestamp, and claims a single asynchronous
// alert dispatch once the outage has lasted at least renewalFailureNotifyAfter.
func (a *App) noteRenewalFailure(accountID int64, now time.Time) (time.Time, bool) {
	if accountID <= 0 {
		return now, false
	}
	a.renewalFailMu.Lock()
	defer a.renewalFailMu.Unlock()
	since, ok := a.renewalFailSince[accountID]
	if !ok {
		since = now
		a.renewalFailSince[accountID] = since
	}
	shouldSend := !a.renewalNotified[accountID] && !a.renewalSending[accountID] && now.Sub(since) >= renewalFailureNotifyAfter
	if shouldSend {
		a.renewalSending[accountID] = true
	}
	return since, shouldSend
}

func (a *App) finishRenewalFailureNotify(accountID int64, since time.Time, delivered bool) {
	if accountID <= 0 {
		return
	}
	a.renewalFailMu.Lock()
	defer a.renewalFailMu.Unlock()
	cur, ok := a.renewalFailSince[accountID]
	if !ok || !cur.Equal(since) {
		delete(a.renewalSending, accountID)
		return
	}
	delete(a.renewalSending, accountID)
	if delivered {
		a.renewalNotified[accountID] = true
	}
}

func (a *App) clearRenewalFailure(accountID int64) {
	if accountID <= 0 {
		return
	}
	a.renewalFailMu.Lock()
	delete(a.renewalFailSince, accountID)
	delete(a.renewalNotified, accountID)
	delete(a.renewalSending, accountID)
	a.renewalFailMu.Unlock()
}

func (a *App) renewalFailureSince(accountID int64) (time.Time, bool) {
	if accountID <= 0 {
		return time.Time{}, false
	}
	a.renewalFailMu.Lock()
	defer a.renewalFailMu.Unlock()
	since, ok := a.renewalFailSince[accountID]
	return since, ok
}

func (a *App) accountRenewalHealth(acc *store.WechatAccount) string {
	if acc == nil {
		return ""
	}
	if acc.Status != nil && *acc.Status == "expired" {
		return ""
	}
	if _, failing := a.renewalFailureSince(acc.ID); failing {
		return "failing"
	}
	return ""
}

func (a *App) enrichAccountPublic(acc *store.WechatAccount) store.AccountPublic {
	if acc == nil {
		return store.AccountPublic{}
	}
	pub := acc.Public()
	pub.RenewalHealth = a.accountRenewalHealth(acc)
	return pub
}

// sameAccountAuthorization verifies that acc was not replaced by a concurrent QR
// re-scan or deleted while a slow protocol/renewal call was in flight.
func (a *App) sameAccountAuthorization(ctx context.Context, acc *store.WechatAccount) (*store.WechatAccount, bool) {
	if acc == nil || a.db == nil {
		return nil, false
	}
	latest, err := a.db.GetAccount(context.WithoutCancel(ctx), acc.ID)
	if err != nil || latest == nil {
		return nil, false
	}
	if latest.OpenID != acc.OpenID || latest.LoginBuffer != acc.LoginBuffer {
		return latest, false
	}
	return latest, true
}

func (a *App) markRejectedAccountDevice(accountID int64, guid string) {
	guid = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(guid, "-", "")))
	if accountID <= 0 || guid == "" {
		return
	}
	a.mu.Lock()
	a.rejectedAccountDevices[accountID] = guid
	a.mu.Unlock()
}

func (a *App) clearRejectedAccountDevice(accountID int64) {
	if accountID <= 0 {
		return
	}
	a.mu.Lock()
	delete(a.rejectedAccountDevices, accountID)
	a.mu.Unlock()
}

func (a *App) isRejectedAccountDevice(accountID int64, guid string) bool {
	guid = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(guid, "-", "")))
	if accountID <= 0 || guid == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rejected, ok := a.rejectedAccountDevices[accountID]
	return ok && strings.EqualFold(rejected, guid)
}

// reusableDeviceIdentity enforces the v0.3.27 (#214) tightened device reuse policy:
// never reuse a bound device identity when the account is expired, switching channel,
// previously rejected with callback HTTP 403, or bound to a legacy/non-PC qimei36.
func (a *App) reusableDeviceIdentity(acc *store.WechatAccount, targetProduct string) (string, string) {
	if acc == nil {
		return "", ""
	}
	if acc.Status != nil && *acc.Status == "expired" {
		return "", ""
	}
	if !strings.EqualFold(acc.ScanChannel(), targetProduct) {
		return "", ""
	}
	guid, qimei := accountDeviceIdentity(acc)
	guid = strings.TrimSpace(guid)
	qimei = strings.TrimSpace(qimei)
	if guid == "" || a.isRejectedAccountDevice(acc.ID, guid) {
		return "", ""
	}
	if targetProduct == "appstore" {
		if real := qr.RealAppstoreQimei36(); real != "" {
			return guid, real
		}
		if qimei == "" || qr.IsLegacySharedAppstoreQimei36(qimei) || !qr.IsPCAppstoreQimei36(qimei) {
			return "", ""
		}
	}
	return guid, qimei
}

func (a *App) releaseUnusedDeviceSubscription(product, guid string, excludeAccountID int64) {
	guid = strings.TrimSpace(guid)
	if guid == "" {
		return
	}
	if product == "" {
		product = "appstore"
	}
	if product != "appstore" && product != "gameassist" {
		return
	}
	if a.db != nil {
		if list, err := a.db.ListAccounts(context.Background()); err == nil {
			for _, other := range list {
				if other == nil || other.ID == excludeAccountID || (other.Status != nil && *other.Status == "expired") {
					continue
				}
				otherGUID, _ := accountDeviceIdentity(other)
				if strings.EqualFold(other.ScanChannel(), product) &&
					strings.EqualFold(strings.TrimSpace(otherGUID), guid) &&
					!a.isRejectedAccountDevice(other.ID, guid) {
					return
				}
			}
		}
	}
	// Also keep if another active pending QR session is currently using this exact device.
	a.mu.Lock()
	for _, s := range a.qrSessions {
		if s == nil || s.Age() > a.cfg.QRSessionTTL || s.HasAuthFailure() {
			continue
		}
		if strings.EqualFold(s.Product, product) && strings.EqualFold(strings.TrimSpace(s.ClientGUID), guid) {
			a.mu.Unlock()
			return
		}
	}
	a.mu.Unlock()
	qr.StopDeviceSubscription(product, guid)
}

func (a *App) stopAccountSubscription(acc *store.WechatAccount) {
	if acc == nil {
		return
	}
	guid, _ := accountDeviceIdentity(acc)
	a.releaseUnusedDeviceSubscription(acc.ScanChannel(), guid, acc.ID)
}

func (a *App) setAccountExpired(ctx context.Context, acc *store.WechatAccount) {
	if acc == nil {
		return
	}
	a.clearUALBackoff(acc.ID)
	a.clearNativeBackoff(acc.ID)
	a.clearRenewalFailure(acc.ID)
	_ = a.db.SetAccountStatus(ctx, acc.ID, "expired")
	a.stopAccountSubscription(acc)
}

func (a *App) autoRefreshAll(ctx context.Context) {
	accounts, err := a.db.ListAccounts(ctx)
	if err != nil {
		log.Printf("[autoRefresh] ListAccounts error: %v", err)
		return
	}
	nowTime := time.Now()
	now := nowTime.Unix()
	aheadSec := int64(a.cfg.KeepAliveAhead.Seconds())
	if aheadSec <= 0 {
		aheadSec = 5 * 60
	}
	for _, acc := range accounts {
		if acc.Status != nil && *acc.Status == "expired" {
			continue
		}
		status := ""
		if acc.Status != nil {
			status = *acc.Status
		}
		var creds protocol.LoginBufferCredentials
		hasCreds := acc.Credentials != nil
		if hasCreds {
			creds = protocol.CredentialsFromMap(acc.Credentials)
		}
		if hasCreds && status != "session_only" && !a.isUALBackedOff(acc.ID) {
			if creds.ShouldBackgroundRenew(now, aheadSec) {
				a.refreshOneAccount(ctx, acc)
				if updated, getErr := a.db.GetAccount(ctx, acc.ID); getErr == nil && updated != nil {
					acc = updated
					if acc.Status != nil {
						status = *acc.Status
					}
					if acc.Credentials != nil {
						creds = protocol.CredentialsFromMap(acc.Credentials)
					}
				}
			}
		}
		// Proactively rotate independent native AutoAuth (cmd 3198) for session_only,
		// non-OAuth-renewable accounts, and standby alive QQBrowser sessions every 18h
		// (or when PSK has <24h left), tracking failures in renewal_health (v0.3.30).
		nativePrimary := status == "session_only" || !hasCreds || !creds.CanRefresh()
		nativeStandby := !nativePrimary && status == "alive" && acc.ScanChannel() == "qbbrowser"
		if (nativePrimary || nativeStandby) && !a.isNativeBackedOff(acc.ID) {
			if a.pool.NativeSessionNeedsRenewal(ctx, acc.ID, a.cfg.TCPProxy, nowTime, 18*time.Hour, 24*time.Hour) {
				a.runNativeKeepAlive(ctx, acc, nativePrimary)
				if updated, getErr := a.db.GetAccount(ctx, acc.ID); getErr == nil && updated != nil {
					acc = updated
					if acc.Status != nil && *acc.Status == "expired" {
						continue
					}
				}
			}
		}
		keepCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		if err := a.pool.KeepSessionFresh(keepCtx, acc.LoginBuffer, acc.ID, a.cfg.TCPProxy, 30*time.Minute); err != nil {
			log.Printf("[autoRefresh] account %d (%s) WMPF session keep-fresh skipped: %v", acc.ID, acc.OpenID, err)
		}
		cancel()
	}
}

func (a *App) runNativeKeepAlive(ctx context.Context, acc *store.WechatAccount, expireOnReject bool) {
	if acc == nil {
		return
	}
	unlock, lockErr := a.lockAccountOp(ctx, acc.ID)
	if lockErr != nil {
		return
	}
	defer unlock()

	startedAt := time.Now()
	rotCtx, rotCancel := context.WithTimeout(ctx, 30*time.Second)
	rotErr := a.pool.TryNativeAutoAuth(rotCtx, acc.ID, a.cfg.TCPProxy)
	rotCancel()

	latest, sameAuth := a.sameAccountAuthorization(ctx, acc)
	if !sameAuth {
		return
	}
	if rotErr == nil {
		a.clearNativeBackoff(acc.ID)
		a.clearRenewalFailure(acc.ID)
		log.Printf("[autoRefresh] account %d (%s) proactive native AutoAuth renewed OK", acc.ID, acc.OpenID)
		return
	}
	var aaRej *protocol.AutoAuthRejectedError
	if expireOnReject && errors.As(rotErr, &aaRej) && aaRej.Stage == "business" && aaRej.Code == -13 &&
		!a.pool.HasReusableSession(ctx, acc.ID, a.cfg.TCPProxy) {
		log.Printf("[autoRefresh] account %d (%s) native AutoAuth rejected (-13) with no reusable session; marking expired", acc.ID, acc.OpenID)
		a.setAccountExpired(context.WithoutCancel(ctx), latest)
		a.notifyAccountRescanAsync(latest)
		return
	}
	// Native keepalive failures enter the unified renewal_health & sustained-failure
	// notification lifecycle (v0.3.30) rather than silently remaining healthy.
	if since, shouldNotify := a.noteRenewalFailure(acc.ID, startedAt); shouldNotify {
		a.notifyAccountRenewalFailureAsync(latest, since, rotErr)
	}
	a.setNativeBackoff(acc.ID, nativeKeepAliveBackoff)
	if ctx.Err() == nil {
		log.Printf("[autoRefresh] account %d (%s) proactive native AutoAuth failed (backoff 15m): %v", acc.ID, acc.OpenID, rotErr)
	}
}

func (a *App) refreshOneAccount(ctx context.Context, acc *store.WechatAccount) {
	if acc == nil || acc.Credentials == nil {
		return
	}
	unlock, lockErr := a.lockAccountOp(ctx, acc.ID)
	if lockErr != nil {
		return
	}
	defer unlock()
	creds := protocol.CredentialsFromMap(acc.Credentials)
	if !creds.CanRefresh() {
		return
	}
	startedAt := time.Now()
	refreshCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	refreshed, err := a.qr.LoginBuffers().RefreshCredentials(refreshCtx, creds)
	latest, sameAuth := a.sameAccountAuthorization(ctx, acc)
	if !sameAuth {
		log.Printf("[autoRefresh] account %d (%s) authorization changed during refresh; discarding stale result", acc.ID, acc.OpenID)
		return
	}
	if err == nil {
		// Native PCMgr keys can rotate without changing the scheduled timestamp (#222).
		renewed := refreshed.ExpiresAt != creds.ExpiresAt ||
			refreshed.AccessToken != creds.AccessToken ||
			refreshed.RefreshToken != creds.RefreshToken ||
			(creds.EffectiveProvider() == "pcmgr" && refreshed.PCMgr != creds.PCMgr)
		if !renewed && latest.Status != nil && *latest.Status == "alive" {
			if creds.ExpiresAt > 0 && time.Now().Unix() >= creds.ExpiresAt {
				a.setUALBackoff(acc.ID, 5*time.Minute)
			} else {
				a.clearUALBackoff(acc.ID)
			}
			return
		}
		acc.Credentials = refreshed.ToMap()
		_ = a.db.SetAccountCredential(context.WithoutCancel(ctx), acc.ID, latest.LoginBuffer, acc.Credentials)
		_ = a.db.SetAccountStatus(context.WithoutCancel(ctx), acc.ID, "alive")
		a.clearUALBackoff(acc.ID)
		if renewed {
			a.clearRenewalFailure(acc.ID)
		}
		log.Printf("[autoRefresh] account %d (%s) credential refreshed OK (provider=%s, expires_in=%ds)", acc.ID, acc.OpenID, refreshed.EffectiveProvider(), refreshed.ExpiresIn)
		return
	}
	if protocol.IsHardCredentialRevoked(err) {
		a.setUALBackoff(acc.ID, 6*time.Hour)
		if a.pool.HasNativeRecovery(ctx, acc.ID, a.cfg.TCPProxy) {
			_ = a.db.SetAccountStatus(context.WithoutCancel(ctx), acc.ID, "session_only")
			a.clearRenewalFailure(acc.ID)
			log.Printf("[autoRefresh] account %d (%s) OAuth revoked upstream; downgraded to session_only (native AutoAuth ready): %v", acc.ID, acc.OpenID, err)
			return
		}
		checkCtx, checkCancel := context.WithTimeout(ctx, 20*time.Second)
		keepErr := a.pool.KeepSessionFresh(checkCtx, "", acc.ID, a.cfg.TCPProxy, 5*time.Minute)
		checkCancel()
		if _, stillSame := a.sameAccountAuthorization(ctx, acc); !stillSame {
			return
		}
		if keepErr == nil {
			_ = a.db.SetAccountStatus(context.WithoutCancel(ctx), acc.ID, "session_only")
			a.clearRenewalFailure(acc.ID)
			log.Printf("[autoRefresh] account %d (%s) OAuth revoked upstream; downgraded to session_only (WMPF session alive): %v", acc.ID, acc.OpenID, err)
			return
		}
		if since, shouldNotify := a.noteRenewalFailure(acc.ID, startedAt); shouldNotify {
			a.notifyAccountRenewalFailureAsync(latest, since, err)
		}
		log.Printf("[autoRefresh] account %d (%s) OAuth revoked upstream (preserving WMPF session until demand fails): %v", acc.ID, acc.OpenID, err)
		return
	}
	if since, shouldNotify := a.noteRenewalFailure(acc.ID, startedAt); shouldNotify {
		a.notifyAccountRenewalFailureAsync(latest, since, err)
	}
	a.setUALBackoff(acc.ID, 5*time.Minute)
	log.Printf("[autoRefresh] account %d (%s) UAL refresh failed (backoff 5m): %v", acc.ID, acc.OpenID, err)
}

func (a *App) Close() error {
	qr.StopAllDeviceSubscriptions()
	if a.db != nil {
		return a.db.Close()
	}
	return nil
}

func (a *App) DB() *store.DB { return a.db }

func (a *App) SetTelegramBot(bot *tgbot.Bot) { a.tgBot = bot }

func (a *App) corsMiddleware() gin.HandlerFunc {
	raw := strings.TrimSpace(a.cfg.CORSAllowOrigins)
	if raw == "" {
		return nil
	}
	wildcard := false
	allowed := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			wildcard = true
		} else if part != "" {
			allowed[part] = true
		}
	}
	return func(c *gin.Context) {
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin != "" {
			c.Writer.Header().Add("Vary", "Origin")
			if wildcard {
				c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
			} else if allowed[origin] {
				c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
				c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			c.Writer.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-YYB-API-Token")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func (a *App) Handler() http.Handler {
	if os.Getenv(gin.EnvGinMode) == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.New()
	router.Use(gin.Logger(), gin.Recovery())
	if cors := a.corsMiddleware(); cors != nil {
		router.Use(cors)
	}

	router.Any("/", gin.WrapF(a.handleIndex))
	router.Any("/scan", gin.WrapF(a.handleScan))
	router.Any("/login", gin.WrapF(a.handleLogin))
	router.Any("/logout", gin.WrapF(a.handleLogout))
	router.Any("/health", func(c *gin.Context) {
		writeJSON(c.Writer, http.StatusOK, gin.H{"ok": true})
	})
	router.Any("/favicon.ico", gin.WrapF(a.serveStaticIcon("favicon.ico", "image/x-icon")))
	router.Any("/apple-touch-icon.png", gin.WrapF(a.serveStaticIcon("apple-touch-icon.png", "image/png")))
	router.Any("/apple-touch-icon-precomposed.png", gin.WrapF(a.serveStaticIcon("apple-touch-icon.png", "image/png")))
	router.Any("/site.webmanifest", gin.WrapF(a.serveStaticIcon("site.webmanifest", "application/manifest+json")))
	router.StaticFS("/static", http.Dir(a.resources.Static))
	router.Any("/api/site-notice", gin.WrapF(a.handleSiteNotice))
	router.Any("/api/scan-channels", gin.WrapF(a.handleScanChannels))
	router.Any("/qr", gin.WrapF(a.handleQRRoot))
	router.Any("/qr/*path", gin.WrapF(a.handleQR))

	adminGroup := router.Group("", a.RequireAdminAuth())
	adminGroup.Any("/admin", gin.WrapF(a.handleAdmin))
	adminGroup.Any("/api/admin/accounts", gin.WrapF(a.handleAdminAccounts))
	adminGroup.Any("/api/admin/accounts/refresh", gin.WrapF(a.handleAdminRefresh))
	adminGroup.Any("/api/admin/accounts/delete", gin.WrapF(a.handleAdminDelete))
	adminGroup.Any("/api/admin/accounts/unbind-gzh", gin.WrapF(a.handleAdminUnbindGzh))
	adminGroup.Any("/api/admin/scripts", gin.WrapF(a.handleAdminScripts))
	adminGroup.Any("/api/admin/scripts/toggle", gin.WrapF(a.handleAdminScriptToggle))
	adminGroup.Any("/api/admin/scripts/sync", gin.WrapF(a.handleAdminScriptsSync))
	adminGroup.Any("/api/admin/scripts/run", gin.WrapF(a.handleAdminScriptRun))
	adminGroup.Any("/api/admin/scripts/flush-digest", gin.WrapF(a.handleAdminFlushDigest))
	adminGroup.Any("/api/admin/notice", gin.WrapF(a.handleAdminNotice))

	userGroup := router.Group("", a.RequireUserAuth())
	userGroup.Any("/my", gin.WrapF(a.handleMy))
	userGroup.Any("/api/my/status", gin.WrapF(a.handleMyStatus))
	userGroup.Any("/api/my/refresh", gin.WrapF(a.handleMyRefresh))
	userGroup.Any("/api/my/avatar", gin.WrapF(a.handleMyAvatar))
	userGroup.Any("/api/my/jd-check", gin.WrapF(a.handleMyJdCheck))
	userGroup.Any("/api/my/jd-cookie", gin.WrapF(a.handleMyJdCookie))
	userGroup.Any("/api/my/scripts", gin.WrapF(a.handleMyScripts))
	userGroup.Any("/api/my/delete", gin.WrapF(a.handleMyDelete))
	userGroup.Any("/api/my/wxpusher/status", gin.WrapF(a.handleMyWxPusherStatus))
	userGroup.Any("/api/my/wxpusher/qrcode", gin.WrapF(a.handleMyWxPusherQRCode))
	userGroup.Any("/api/my/wxpusher/bind", gin.WrapF(a.handleMyWxPusherBind))
	userGroup.Any("/api/my/wxpusher/unbind", gin.WrapF(a.handleMyWxPusherUnbind))
	userGroup.Any("/api/my/wxpusher/test", gin.WrapF(a.handleMyWxPusherTest))
	userGroup.Any("/api/wx/bind-code", gin.WrapF(a.handleWxBindCode))
	userGroup.Any("/api/wx/bind-status", gin.WrapF(a.handleWxBindStatus))

	router.Any("/api/wxpusher/callback", gin.WrapF(a.handleWxPusherCallback))
	router.Any("/api/wx/mp-proxy", gin.WrapF(a.handleWxMpProxy))
	router.Any("/api/wx/mp-proxy/*subpath", gin.WrapF(a.handleWxMpProxy))
	router.Any("/api/wx/bind", gin.WrapF(a.handleWxBind))
	router.Any("/api/wx/renew", gin.WrapF(a.handleWxRenew))
	router.Any("/api/wx/unbind", gin.WrapF(a.handleWxUnbind))
	router.Any("/api/wx/pending", gin.WrapF(a.handleWxPending))

	protected := router.Group("", a.authMiddleware())
	protected.Any("/docs", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, "/docs/index.html")
	})
	protected.Any("/docs/*path", gin.WrapF(a.handleDocs))
	protected.Any("/openapi.json", gin.WrapF(a.handleOpenAPI))
	protected.Any("/accounts", gin.WrapF(a.handleAccountsRoot))
	protected.Any("/accounts/avatar", gin.WrapF(a.handleAccountAvatar))
	protected.Any("/accounts/refresh", gin.WrapF(a.handleAccountRefresh))
	protected.Any("/accounts/resync", gin.WrapF(a.handleAccountResync))
	protected.Any("/wxapp/getCode", gin.WrapF(a.handleGetCode))
	protected.Any("/wx/code", gin.WrapF(a.handleGetCode))
	protected.Any("/wxapp/getH5Code", gin.WrapF(a.handleGetH5Code))
	protected.Any("/wxapp/OAuthAuthorize", gin.WrapF(a.handleGetH5Code))
	protected.Any("/wx/h5code", gin.WrapF(a.handleGetH5Code))
	protected.Any("/wxapp/getPhoneNumber", gin.WrapF(a.handleGetPhoneNumber))
	protected.Any("/wxapp/operateWxData", gin.WrapF(a.handleOperateWXData))
	protected.Any("/api/wx/push", gin.WrapF(a.handleWxPush))
	protected.Any("/api/wx/notify", gin.WrapF(a.handleWxAlertNotify))

	router.NoRoute(func(c *gin.Context) {
		writeError(c.Writer, http.StatusNotFound, "not found")
	})

	return router
}

func (a *App) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		adminCookie, err := c.Cookie("yyb_admin")
		if err == nil && a.webAuth.IsValidAdmin(adminCookie) {
			c.Next()
			return
		}

		clientIP := c.ClientIP()
		for _, allowed := range a.cfg.AllowedIPs {
			if clientIP == allowed {
				c.Next()
				return
			}
		}

		if a.cfg.APIToken != "" {
			auth := c.GetHeader("Authorization")
			if strings.HasPrefix(auth, "Bearer ") && subtle.ConstantTimeCompare([]byte(auth[7:]), []byte(a.cfg.APIToken)) == 1 {
				c.Next()
				return
			}
		}

		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": 401, "msg": "unauthorized", "data": nil})
	}
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.serveHTMLPage(w, r, filepath.Join(a.resources.Templates, "scan.html"), fallbackScanHTML)
}

func (a *App) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.serveHTMLPage(w, r, filepath.Join(a.resources.Templates, "scan.html"), fallbackScanHTML)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if cookie, err := r.Cookie("yyb_admin"); err == nil && a.webAuth.IsValidAdmin(cookie.Value) {
			http.Redirect(w, r, "/admin", http.StatusFound)
			return
		}
		a.serveHTMLPage(w, r, filepath.Join(a.resources.Templates, "login.html"), fallbackLoginHTML)
	case http.MethodPost:
		_ = r.ParseForm()
		user := strings.TrimSpace(r.FormValue("username"))
		pass := r.FormValue("password")
		if user == "" || pass == "" {
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				if user == "" {
					user = strings.TrimSpace(body.Username)
				}
				if pass == "" {
					pass = body.Password
				}
			}
		}
		if a.cfg.WebUser == "" || a.cfg.WebPass == "" {
			writeError(w, http.StatusServiceUnavailable, "服务端尚未配置管理员账号密码（请设置 YYB_WEB_USER 与 YYB_WEB_PASS）")
			return
		}
		if user == "" || pass == "" {
			writeError(w, http.StatusBadRequest, "请输入管理员账号和密码")
			return
		}
		if a.webAuth.CheckAdminLogin(user, pass) {
			token, expiry := a.webAuth.CreateAdminSession(24 * time.Hour)
			http.SetCookie(w, sessionCookie(r, "yyb_admin", token, expiry))
			writeJSON(w, http.StatusOK, gin.H{"ok": true, "redirect": "/admin"})
		} else {
			writeError(w, http.StatusUnauthorized, "管理员账号或密码错误，请重新输入")
		}
	default:
		writeError(w, http.StatusMethodNotAllowed, "请求方式不支持")
	}
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	wasAdmin := false
	if cookie, err := r.Cookie("yyb_admin"); err == nil && cookie.Value != "" {
		wasAdmin = a.webAuth.IsValidAdmin(cookie.Value)
		a.webAuth.DestroyAdminSession(cookie.Value)
	}
	if userCookie, err := r.Cookie("yyb_user"); err == nil && userCookie.Value != "" {
		_ = a.db.DeleteUserSession(r.Context(), userCookie.Value)
	}
	for _, name := range []string{"yyb_admin", "yyb_user"} {
		c := sessionCookie(r, name, "", time.Now())
		c.MaxAge = -1
		http.SetCookie(w, c)
	}
	redirectTarget := "/scan"
	if wasAdmin {
		redirectTarget = "/login"
	}
	if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, redirectTarget, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, gin.H{"ok": true, "redirect": redirectTarget})
}

func (a *App) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.serveHTMLPage(w, r, filepath.Join(a.resources.Templates, "index.html"), fallbackIndexHTML)
}

func (a *App) handleMy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.serveHTMLPage(w, r, filepath.Join(a.resources.Templates, "user.html"), fallbackMyHTML)
}

func (a *App) handleDocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.URL.Path == "/docs/" {
		http.Redirect(w, r, "/docs/index.html", http.StatusMovedPermanently)
		return
	}
	swaggerDocsHandler.ServeHTTP(w, r)
}

func (a *App) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeRawJSON(w, http.StatusOK, openAPISpec)
}

func (a *App) handleSiteNotice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if a.db == nil {
		writeJSON(w, http.StatusOK, gin.H{"active": false})
		return
	}
	notice, err := a.db.GetSiteNotice(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !notice.IsActive() {
		writeJSON(w, http.StatusOK, gin.H{
			"active":     false,
			"enabled":    notice.Enabled,
			"updated_at": notice.UpdatedAt,
		})
		return
	}
	writeJSON(w, http.StatusOK, gin.H{
		"active":     true,
		"enabled":    true,
		"level":      notice.Level,
		"title":      notice.Title,
		"content":    notice.Content,
		"updated_at": notice.UpdatedAt,
	})
}

func (a *App) handleAdminNotice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		notice, err := a.db.GetSiteNotice(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, gin.H{
			"active":     notice.IsActive(),
			"enabled":    notice.Enabled,
			"level":      notice.Level,
			"title":      notice.Title,
			"content":    notice.Content,
			"updated_at": notice.UpdatedAt,
		})
	case http.MethodPut, http.MethodPost:
		var body struct {
			Enabled bool   `json:"enabled"`
			Level   string `json:"level"`
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if err := decodeOptionalJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		saved, err := a.db.SetSiteNotice(r.Context(), store.SiteNotice{
			Enabled: body.Enabled,
			Level:   body.Level,
			Title:   body.Title,
			Content: body.Content,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, gin.H{
			"ok":         true,
			"active":     saved.IsActive(),
			"enabled":    saved.Enabled,
			"level":      saved.Level,
			"title":      saved.Title,
			"content":    saved.Content,
			"updated_at": saved.UpdatedAt,
		})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *App) handleScanChannels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_channel": qr.DefaultProduct(),
		"channels":        qr.ScanChannels(),
	})
}

func (a *App) handleQRRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/qr" {
		writeError(w, http.StatusNotFound, "qr session not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var reqBody struct {
		Product string `json:"product"`
		Channel string `json:"channel"`
		Ref     string `json:"ref"`
		Account string `json:"account"`
	}
	_ = decodeOptionalJSON(r, &reqBody)
	product := firstNonEmpty(
		r.URL.Query().Get("product"),
		r.URL.Query().Get("channel"),
		reqBody.Product,
		reqBody.Channel,
	)
	resolvedProduct, err := qr.NormalizeProduct(product)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var targetAcc *store.WechatAccount
	boundGUID, boundQimei := "", ""
	if accountRef := strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("ref"), r.URL.Query().Get("account"), reqBody.Ref, reqBody.Account)); accountRef != "" {
		acc, accErr := a.db.ResolveAccount(r.Context(), accountRef)
		if accErr != nil {
			writeError(w, http.StatusNotFound, "account not found: "+accountRef)
			return
		}
		targetAcc = acc
		boundGUID, boundQimei = a.reusableDeviceIdentity(acc, resolvedProduct)
	}
	a.pruneQR()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), a.cfg.RequestTimeout+35*time.Second)
	defer cancel()
	img, err := a.qr.GetQRCodeImageForProductWithDevice(ctx, resolvedProduct, boundGUID, boundQimei)
	if err != nil {
		log.Printf("[qr] GetQRCodeImageForProductWithDevice(%s) failed: %v", resolvedProduct, err)
		writeError(w, http.StatusFailedDependency, err.Error())
		return
	}
	a.mu.Lock()
	a.qrSessions[img.Session.ID] = img.Session
	if targetAcc != nil {
		a.qrSessionTargetAccount[img.Session.ID] = targetAcc.ID
	}
	var superseded []*qr.Session
	if (img.Session.Product == "appstore" || img.Session.Product == "gameassist") && img.Session.ClientGUID != "" {
		for sid, sess := range a.qrSessions {
			if sid != img.Session.ID && sess.Product == img.Session.Product && sess.ClientGUID == img.Session.ClientGUID {
				delete(a.qrSessions, sid)
				delete(a.qrSessionTargetAccount, sid)
				superseded = append(superseded, sess)
			}
		}
	}
	keep := make(map[string]bool, len(a.qrSessions))
	for sid := range a.qrSessions {
		keep[sid] = true
	}
	a.mu.Unlock()
	for _, sess := range superseded {
		if sess.TryLockConfirm() {
			sess.Close()
			sess.UnlockConfirm()
			_ = os.Remove(a.resources.qrPath(sess.ID))
		}
	}
	path := a.resources.qrPath(img.Session.ID)
	_ = os.WriteFile(path, img.ImageBytes, 0o644)
	a.cleanupQR(keep)
	out := map[string]any{
		"session_id": img.Session.ID,
		"product":    img.Session.Product,
		"status":     img.Session.Status,
		"image_url":  "/qr/" + img.Session.ID + "/image",
	}
	if r.URL.Query().Get("as_base64") == "true" {
		out["image_base64"] = qr.DataURIJPEG(img.ImageBytes)
	} else {
		out["image_base64"] = nil
	}
	writeJSON(w, http.StatusOK, out)
}

func isTerminalCallbackError(err error) bool {
	var appErr *qr.AppstoreCallbackError
	if errors.As(err, &appErr) {
		return true
	}
	var gaErr *gameassist.CallbackError
	if errors.As(err, &gaErr) {
		return true
	}
	var gaRej *gameassist.ExchangeRejectedError
	return errors.As(err, &gaRej)
}

func (a *App) handleCallbackFailure(sessionID string, sess *qr.Session, err error) {
	if sess == nil || err == nil || !isTerminalCallbackError(err) {
		return
	}
	shouldRejectDevice := false
	var appErr *qr.AppstoreCallbackError
	var gaErr *gameassist.CallbackError
	if errors.As(err, &appErr) {
		// Only code=-107 on direct HTTP 403 proves an invalid/unregistered device GUID (#219).
		// Account login risk (-105), param errors (-109), and redirected 403s must not burn the bound device.
		shouldRejectDevice = appErr.IsDeviceRejection()
	} else if errors.As(err, &gaErr) {
		shouldRejectDevice = gaErr.Status == http.StatusForbidden && (gaErr.Code == 0 || gaErr.Code == -107)
	}
	a.mu.Lock()
	targetAccountID := a.qrSessionTargetAccount[sessionID]
	a.mu.Unlock()
	if shouldRejectDevice && targetAccountID > 0 {
		a.markRejectedAccountDevice(targetAccountID, sess.ClientGUID)
	}
	_ = os.Remove(a.resources.qrPath(sessionID))
	if sess.ClientGUID != "" {
		a.releaseUnusedDeviceSubscription(sess.Product, sess.ClientGUID, 0)
	}
}

func (a *App) handleQR(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/qr/"), "/")
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "qr session not found")
		return
	}
	sessionID, action := parts[0], parts[1]
	switch action {
	case "image":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		path := a.resources.qrPath(sessionID)
		if _, err := os.Stat(path); err != nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		http.ServeFile(w, r, path)
	case "poll":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		sess := a.getQRSession(sessionID)
		if sess == nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		result, err := a.qr.PollQRCode(r.Context(), sess)
		if err != nil {
			a.handleCallbackFailure(sessionID, sess, err)
			if writeCallbackError(w, err) {
				return
			}
			log.Printf("[qr] PollQRCode failed: %v", err)
			writeError(w, http.StatusFailedDependency, err.Error())
			return
		}
		if terminalQR(result.Status) {
			a.dropQRSession(sessionID)
		}
		writeJSON(w, http.StatusOK, result)
	case "confirm":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		sess := a.getQRSession(sessionID)
		if sess == nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		sess.LockConfirm()
		defer sess.UnlockConfirm()

		if confirmedID := sess.GetConfirmedAccountID(); confirmedID > 0 {
			if existingAcc, getErr := a.db.GetAccount(r.Context(), confirmedID); getErr == nil && existingAcc != nil {
				if userToken, tokErr := a.db.CreateUserSession(r.Context(), existingAcc.ID, 7*24*time.Hour); tokErr == nil && userToken != "" {
					http.SetCookie(w, sessionCookie(r, "yyb_user", userToken, time.Now().Add(7*24*time.Hour)))
				}
				writeJSON(w, http.StatusOK, gin.H{"account": a.enrichAccountPublic(existingAcc), "redirect": "/my"})
				return
			}
		}
		result, err := a.getLoginBufferWithRetry(r.Context(), sess)
		if err != nil {
			a.handleCallbackFailure(sessionID, sess, err)
			if !writeCallbackError(w, err) {
				writeError(w, http.StatusConflict, "buffer not ready: "+err.Error())
			}
			return
		}
		var userInfo map[string]any
		if ui, err := a.qr.LoginBuffers().FetchUserInfo(r.Context(), result.Credentials); err == nil {
			userInfo = ui
		}
		acc, err := a.storeFromScan(r.Context(), result.LoginBuffer, result.Credentials, userInfo)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		sess.SetConfirmedAccountID(acc.ID)
		sess.Close()
		_ = os.Remove(a.resources.qrPath(sessionID))
		go a.runReconcileSafe(context.Background())

		userToken, err := a.db.CreateUserSession(r.Context(), acc.ID, 7*24*time.Hour)
		if err == nil && userToken != "" {
			http.SetCookie(w, sessionCookie(r, "yyb_user", userToken, time.Now().Add(7*24*time.Hour)))
		}
		resp := gin.H{"account": a.enrichAccountPublic(acc), "redirect": "/my"}
		writeJSON(w, http.StatusOK, resp)
	default:
		writeError(w, http.StatusNotFound, "qr session not found")
	}
}

func (a *App) handleAccountsRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		accounts, err := a.db.ListAccounts(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]store.AccountPublic, 0, len(accounts))
		for _, acc := range accounts {
			out = append(out, a.enrichAccountPublic(acc))
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodDelete:
		var acc *store.WechatAccount
		var ok bool
		if rawID := strings.TrimSpace(r.URL.Query().Get("account_id")); rawID != "" {
			id, parseErr := strconv.ParseInt(rawID, 10, 64)
			if parseErr != nil || id <= 0 {
				writeError(w, http.StatusBadRequest, "invalid account_id")
				return
			}
			var getErr error
			acc, getErr = a.db.GetAccount(r.Context(), id)
			if getErr != nil {
				if errors.Is(getErr, sql.ErrNoRows) {
					writeError(w, http.StatusNotFound, "account not found: "+rawID)
				} else {
					writeError(w, http.StatusInternalServerError, getErr.Error())
				}
				return
			}
			ok = true
		} else {
			acc, ok = a.resolveAccountFromQuery(w, r)
		}
		if !ok {
			return
		}
		var body struct {
			ExpectedOpenID    string `json:"expected_openid"`
			ExpectedCreatedAt int64  `json:"expected_created_at"`
			ExpectedUpdatedAt int64  `json:"expected_updated_at"`
			ExpectedStatus    string `json:"expected_status"`
		}
		if err := decodeOptionalJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		curStatus := deref(acc.Status)
		if (body.ExpectedOpenID != "" && body.ExpectedOpenID != acc.OpenID) ||
			(body.ExpectedCreatedAt > 0 && body.ExpectedCreatedAt != acc.CreatedAt) ||
			(body.ExpectedUpdatedAt > 0 && body.ExpectedUpdatedAt != acc.UpdatedAt) ||
			(body.ExpectedStatus != "" && body.ExpectedStatus != curStatus) {
			writeError(w, http.StatusConflict, "账号身份或状态已变化，请刷新列表后重新选择")
			return
		}
		if err := a.purgeAccountCompletely(r.Context(), acc); err != nil {
			if errors.Is(err, store.ErrAccountAuthorizationChanged) || errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusConflict, "账号已变化或已被删除，请刷新列表后重新确认")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": acc.ID, "openid": acc.OpenID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *App) handleAccountAvatar(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/avatar" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.resolveAccountFromQuery(w, r)
	if !ok {
		return
	}
	a.serveAvatar(w, r, acc)
}

func (a *App) handleAccountRefresh(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/refresh" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body accountRefIn
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		a.refreshAll(w, r)
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	status := a.refreshLiveness(r.Context(), acc)
	writeJSON(w, http.StatusOK, refreshOut(acc, status))
}

func (a *App) handleAccountResync(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/resync" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body accountRefIn
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		a.resyncAll(w, r)
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	updated, err := a.resyncProfile(r.Context(), acc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.enrichAccountPublic(updated))
}

var builtinNonMiniProgramAppIDs = map[string]string{
	"wx2f5d8f9715c59d10": "京东网页登录护照公众号",
	"wx5cd60c5d4817a188": "腾讯电脑管家网站应用",
}

func (a *App) handleGetCode(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/getCode", "/wx/code") {
		return
	}
	a.callWXApp(w, r, false, true, a.invokeGetCode)
}

func (a *App) handleGetH5Code(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wx/h5code", "/wxapp/getH5Code", "/wxapp/OAuthAuthorize") {
		return
	}
	var body struct {
		Ref         string         `json:"ref"`
		AppID       string         `json:"app_id"`
		AppIDAlt    string         `json:"appid"`
		RedirectURI string         `json:"redirect_uri"`
		Scope       string         `json:"scope"`
		State       string         `json:"state"`
		Payload     map[string]any `json:"payload"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	appID := strings.TrimSpace(body.AppID)
	if appID == "" {
		appID = strings.TrimSpace(body.AppIDAlt)
	}
	redirectURI := strings.TrimSpace(body.RedirectURI)
	scope := strings.TrimSpace(body.Scope)
	state := strings.TrimSpace(body.State)
	if body.Payload != nil {
		if redirectURI == "" {
			redirectURI = strings.TrimSpace(stringFromAny(body.Payload["redirect_uri"]))
		}
		if scope == "" {
			scope = strings.TrimSpace(stringFromAny(body.Payload["scope"]))
		}
		if state == "" {
			state = strings.TrimSpace(stringFromAny(body.Payload["state"]))
		}
	}
	if strings.TrimSpace(body.Ref) == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return
	}
	if appID == "" {
		writeError(w, http.StatusBadRequest, "app_id is required")
		return
	}
	if redirectURI == "" {
		writeError(w, http.StatusBadRequest, "redirect_uri is required")
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	result, err := a.invokeWXAppWithMode(r.Context(), acc, appID, nil, true, func(ctx context.Context, acc *store.WechatAccount, appID string, _ map[string]any) (map[string]any, error) {
		return a.pool.GetH5Code(ctx, acc.LoginBuffer, appID, redirectURI, scope, state, acc.ID, a.cfg.TCPProxy)
	})
	if err != nil {
		log.Printf("[h5code] account %d (%s) app=%s scope=%s failed: %v", acc.ID, acc.OpenID, appID, scope, err)
		var expired accountExpiredError
		if errors.As(err, &expired) {
			writeError(w, http.StatusConflict, expired.clientMessage())
			return
		}
		writeError(w, http.StatusFailedDependency, "h5code call failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"openid": acc.OpenID, "result": result})
}

func (a *App) handleGetPhoneNumber(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/getPhoneNumber") {
		return
	}
	a.callWXApp(w, r, false, false, a.invokeGetPhoneNumber)
}

func (a *App) handleOperateWXData(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/operateWxData") {
		return
	}
	a.callWXApp(w, r, true, false, a.invokeOperateWXData)
}

func acceptWXAppRoute(w http.ResponseWriter, r *http.Request, paths ...string) bool {
	matched := false
	for _, p := range paths {
		if r.URL.Path == p {
			matched = true
			break
		}
	}
	if !matched {
		writeError(w, http.StatusNotFound, "not found")
		return false
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

type accountRefIn struct {
	Ref string `json:"ref"`
}

type wxappRequest struct {
	Ref     string         `json:"ref"`
	AppID   string         `json:"app_id"`
	Payload map[string]any `json:"payload"`
}

type wxappCall func(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any) (map[string]any, error)

func (a *App) callWXApp(w http.ResponseWriter, r *http.Request, requirePayload, enforceCodeBurst bool, call wxappCall) {
	var body wxappRequest
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return
	}
	if body.AppID == "" {
		writeError(w, http.StatusBadRequest, "app_id is required")
		return
	}
	if requirePayload && body.Payload == nil {
		writeError(w, http.StatusBadRequest, "payload is required")
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	if enforceCodeBurst && a.codeBurst != nil {
		if allowed, retryAfter := a.codeBurst.allow(acc.ID, body.AppID); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeError(w, http.StatusTooManyRequests, formatBurstLimitMessage(a.codeBurst.limit, a.codeBurst.window, retryAfter))
			return
		}
	}
	result, err := a.invokeWXApp(r.Context(), acc, body.AppID, body.Payload, call)
	if err != nil {
		log.Printf("[wxapp] account %d (%s) app=%s failed: %v", acc.ID, acc.OpenID, body.AppID, err)
		var expired accountExpiredError
		var loginRej *protocol.LoginCodeRejectedError
		switch {
		case errors.As(err, &expired):
			writeError(w, http.StatusConflict, expired.clientMessage())
		case strings.Contains(err.Error(), "non-miniprogram AppID"):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.As(err, &loginRej) && loginRej.Code == -12030:
			writeError(w, http.StatusForbidden, "target app_id is not a miniprogram (code=-12030); use /wx/h5code instead")
		case errors.As(err, &loginRej):
			writeError(w, http.StatusBadGateway, err.Error())
		default:
			writeError(w, http.StatusFailedDependency, "call failed: "+err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"openid": acc.OpenID, "result": result})
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (a *App) resolveAccountFromQuery(w http.ResponseWriter, r *http.Request) (*store.WechatAccount, bool) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if ref == "" {
		writeError(w, http.StatusBadRequest, "ref query param is required")
		return nil, false
	}
	return a.resolveAccountRef(w, r, ref)
}

func (a *App) resolveAccountRef(w http.ResponseWriter, r *http.Request, ref string) (*store.WechatAccount, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return nil, false
	}
	acc, err := a.db.ResolveAccount(r.Context(), ref)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "account not found: "+ref)
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return nil, false
	}
	return acc, true
}

func (a *App) refreshAll(w http.ResponseWriter, r *http.Request) {
	accounts, err := a.db.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		out = append(out, refreshOut(acc, a.refreshLiveness(r.Context(), acc)))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) resyncAll(w http.ResponseWriter, r *http.Request) {
	accounts, err := a.db.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]store.AccountPublic, 0, len(accounts))
	for _, acc := range accounts {
		updated, err := a.resyncProfile(r.Context(), acc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, a.enrichAccountPublic(updated))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) serveAvatar(w http.ResponseWriter, r *http.Request, acc *store.WechatAccount) {
	if acc.Avatar != nil && *acc.Avatar != "" {
		if _, err := os.Stat(*acc.Avatar); err == nil {
			w.Header().Set("Content-Type", "image/jpeg")
			http.ServeFile(w, r, *acc.Avatar)
			return
		}
		if strings.HasPrefix(*acc.Avatar, "http://") || strings.HasPrefix(*acc.Avatar, "https://") {
			http.Redirect(w, r, *acc.Avatar, http.StatusFound)
			return
		}
	}
	writeError(w, http.StatusNotFound, "no avatar")
}

func accountDeviceIdentity(acc *store.WechatAccount) (guid, qimei string) {
	if acc == nil || acc.Credentials == nil {
		return "", ""
	}
	if v, ok := acc.Credentials["device_guid"].(string); ok {
		guid = v
	}
	if v, ok := acc.Credentials["device_qimei36"].(string); ok {
		qimei = v
	}
	return guid, qimei
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (a *App) getLoginBufferWithRetry(ctx context.Context, sess *qr.Session) (protocol.LoginBufferResult, error) {
	result, err := a.qr.GetLoginBuffer(ctx, sess)
	if err == nil || !shouldRetryConfirmBuffer(err) {
		return result, err
	}
	retryCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-retryCtx.Done():
			return result, err
		case <-ticker.C:
			result, err = a.qr.GetLoginBuffer(retryCtx, sess)
			if err == nil || !shouldRetryConfirmBuffer(err) {
				return result, err
			}
		}
	}
}

func shouldRetryConfirmBuffer(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if isTerminalCallbackError(err) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var bufRej *pcmgr.BufferRejectedError
	return errors.As(err, &bufRej)
}

func extractScanUnionID(creds protocol.LoginBufferCredentials, userInfo map[string]any) string {
	if s := strings.TrimSpace(creds.PCMgr.UnionID); s != "" {
		return s
	}
	if s := strings.TrimSpace(creds.QBBrowser.UnionID); s != "" {
		return s
	}
	for _, k := range []string{"unionid", "union_id", "unionId"} {
		if s := strings.TrimSpace(stringFromAny(userInfo[k])); s != "" {
			return s
		}
	}
	return ""
}

func (a *App) storeFromScan(ctx context.Context, loginBuffer string, creds protocol.LoginBufferCredentials, userInfo map[string]any) (*store.WechatAccount, error) {
	var existingAcc *store.WechatAccount
	if acc, err := a.db.GetAccountByOpenID(ctx, creds.OpenID); err == nil && acc != nil {
		existingAcc = acc
	}
	if existingAcc == nil {
		if unionID := extractScanUnionID(creds, userInfo); unionID != "" {
			if acc, err := a.db.FindAccountByUnionID(ctx, unionID); err == nil && acc != nil {
				existingAcc = acc
			}
		}
	}

	seedOpenID := creds.OpenID
	if existingAcc != nil && existingAcc.OpenID != "" {
		seedOpenID = existingAcc.OpenID
	}

	warmupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	warmedSess, warmErr := a.pool.WarmupLoginBuffer(warmupCtx, loginBuffer, seedOpenID, a.cfg.TCPProxy)
	cancel()

	var uinPtr *int64
	if warmErr == nil && warmedSess.Session.UIN > 0 {
		u := warmedSess.Session.UIN
		uinPtr = &u
		if existingAcc == nil {
			if byUIN, err := a.db.GetAccountByUIN(ctx, u); err == nil && byUIN != nil {
				existingAcc = byUIN
				log.Printf("[storeFromScan] matched existing account %d (%s) by WeChat UIN %d for in-place %s upgrade",
					byUIN.ID, byUIN.OpenID, u, creds.EffectiveProvider())
			}
		}
	}

	oldChannel := ""
	oldGUID := ""
	if existingAcc != nil {
		oldChannel = existingAcc.ScanChannel()
		oldGUID, _ = accountDeviceIdentity(existingAcc)
	}

	targetOpenID := creds.OpenID
	if existingAcc != nil && existingAcc.OpenID != "" {
		targetOpenID = existingAcc.OpenID
	}
	nick := pickNickname(userInfo, creds.Nickname)
	avatar := a.resolveAvatar(ctx, targetOpenID, userInfo)
	status := "alive"
	credsMap := creds.ToMapForScan()

	var (
		acc *store.WechatAccount
		err error
	)
	if existingAcc != nil {
		acc, err = a.db.UpdateAccountInPlace(ctx, existingAcc.ID, loginBuffer, stringPtrMaybe(nick), stringPtrMaybe(avatar), userInfo, credsMap, &status, uinPtr)
	} else {
		acc, err = a.db.UpsertAccount(ctx, targetOpenID, loginBuffer, stringPtrMaybe(nick), stringPtrMaybe(nick), stringPtrMaybe(avatar), userInfo, credsMap, &status)
	}
	if err != nil {
		return nil, err
	}

	a.clearUALBackoff(acc.ID)
	a.clearNativeBackoff(acc.ID)
	a.clearRenewalFailure(acc.ID)
	a.clearRejectedAccountDevice(acc.ID)
	if oldGUID != "" && (!strings.EqualFold(oldChannel, acc.ScanChannel()) || !strings.EqualFold(oldGUID, creds.DeviceGUID)) {
		qr.StopDeviceSubscription(oldChannel, oldGUID)
	}
	_ = a.db.InvalidateAllSessions(ctx, acc.ID)
	_ = a.db.SetJdRiskURL(ctx, acc.ID, "")
	_ = a.db.MarkWxPusherNotified(ctx, acc.ID, "clear_rescan", 0)

	if warmErr != nil {
		log.Printf("[storeFromScan] account %d (%s) session warmup failed (will retry on demand): %v", acc.ID, acc.OpenID, warmErr)
	} else {
		if saveErr := a.pool.SaveWarmedSession(ctx, acc.ID, warmedSess, a.cfg.TCPProxy); saveErr != nil {
			log.Printf("[storeFromScan] account %d (%s) save warmed session error: %v", acc.ID, acc.OpenID, saveErr)
		} else if refreshedAcc, getErr := a.db.GetAccount(ctx, acc.ID); getErr == nil && refreshedAcc != nil {
			acc = refreshedAcc
		}
	}

	if a.tgBot != nil && acc != nil {
		ev := tgbot.NewLoginEvent{
			OpenID:   acc.OpenID,
			Nickname: nick,
			UIN:      acc.UIN,
			Avatar:   avatar,
		}
		a.tgBot.NotifyLogin(ev)
	}
	return acc, nil
}

func (a *App) refreshLiveness(ctx context.Context, acc *store.WechatAccount) string {
	if acc.LoginBuffer == "" {
		a.setAccountExpired(ctx, acc)
		return "expired"
	}
	proxy := a.cfg.TCPProxy
	err := a.pool.CheckLiveness(ctx, acc.LoginBuffer, acc.ID, proxy)
	if err == nil {
		targetStatus := "alive"
		if acc.Status != nil && *acc.Status == "session_only" {
			targetStatus = "session_only"
		}
		_ = a.db.SetAccountStatus(ctx, acc.ID, targetStatus)
		return targetStatus
	}
	if isLoginBufferExpiredErr(err) {
		if autoErr := a.pool.TryNativeAutoAuth(ctx, acc.ID, proxy); autoErr == nil {
			if _, same := a.sameAccountAuthorization(ctx, acc); same {
				_ = a.db.SetAccountStatus(ctx, acc.ID, "session_only")
				a.clearRenewalFailure(acc.ID)
			}
			return "session_only"
		}
		if refreshed, reason := a.tryRefreshLoginBuffer(ctx, acc); refreshed {
			_ = a.db.InvalidateAllSessions(ctx, acc.ID)
			if retryErr := a.pool.CheckLiveness(ctx, acc.LoginBuffer, acc.ID, proxy); retryErr == nil {
				_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
				return "alive"
			} else if !isLoginBufferExpiredErr(retryErr) {
				log.Printf("[refreshLiveness] 账号 %d (%s) 刷新 login_buffer 后检测遇到临时错误: %v", acc.ID, acc.OpenID, retryErr)
			} else {
				if latest, same := a.sameAccountAuthorization(ctx, acc); !same {
					if latest != nil && latest.Status != nil {
						return *latest.Status
					}
					return "alive"
				}
				log.Printf("[refreshLiveness] 账号 %d (%s) 刷新 login_buffer 后微信认证仍失效: %v", acc.ID, acc.OpenID, retryErr)
				a.setAccountExpired(ctx, acc)
				a.notifyAccountRescanAsync(acc)
				return "expired"
			}
		} else {
			if latest, same := a.sameAccountAuthorization(ctx, acc); !same {
				if latest != nil && latest.Status != nil {
					return *latest.Status
				}
				return "alive"
			}
			log.Printf("[refreshLiveness] 账号 %d (%s) 微信认证已失效: %v (%s)", acc.ID, acc.OpenID, err, reason)
			a.setAccountExpired(ctx, acc)
			a.notifyAccountRescanAsync(acc)
			return "expired"
		}
	}
	currentStatus := "alive"
	if acc.Status != nil && *acc.Status != "" {
		currentStatus = *acc.Status
	}
	return currentStatus
}

func (a *App) resyncProfile(ctx context.Context, acc *store.WechatAccount) (*store.WechatAccount, error) {
	nick := pickNickname(acc.UserInfo, deref(acc.Nickname))
	avatar := a.resolveAvatar(ctx, acc.OpenID, acc.UserInfo)
	if avatar == "" {
		avatar = deref(acc.Avatar)
	}
	if err := a.db.SetAccountProfile(ctx, acc.ID, stringPtrMaybe(nick), stringPtrMaybe(avatar), acc.UserInfo); err != nil {
		return nil, err
	}
	return a.db.GetAccount(ctx, acc.ID)
}

type accountExpiredError struct {
	openid string
	detail string
}

func (e accountExpiredError) Error() string {
	if e.detail != "" {
		return "account expired: " + e.openid + " (" + e.detail + ")"
	}
	return "account expired: " + e.openid
}

func (e accountExpiredError) clientMessage() string {
	if e.detail != "" {
		return "account login_buffer expired (" + e.detail + "); re-scan required"
	}
	return "account login_buffer expired (refresh failed); re-scan required"
}

func isLoginBufferExpiredErr(err error) bool {
	if err == nil {
		return false
	}
	var manualRej *protocol.ManualAuthRejectedError
	if errors.As(err, &manualRej) {
		return true
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "manualauth failed") ||
		strings.Contains(errStr, "manualauthresponse missing") ||
		strings.Contains(errStr, "manualauthresponse rejected") ||
		strings.Contains(errStr, "manualauthresponse ") ||
		strings.Contains(errStr, "login_buffer is empty") ||
		strings.Contains(errStr, "login_buffer expired")
}

func isNonRetryableBizErr(err error) bool {
	if err == nil {
		return false
	}
	if protocol.IsBusinessResponseRejection(err) ||
		errors.Is(err, protocol.ErrLoginCodeUnavailable) ||
		errors.Is(err, protocol.ErrLoginCodeMalformed) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "wx.login returned empty code") ||
		strings.Contains(msg, "non-miniprogram AppID") ||
		strings.Contains(msg, "appid must be") ||
		strings.Contains(msg, "redirect_uri") ||
		strings.Contains(msg, "scope must be") ||
		strings.Contains(msg, "state is invalid") ||
		strings.Contains(msg, "h5 oauth:") ||
		strings.Contains(msg, "h5 a8key:")
}

func shouldRebuildSession(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	if protocol.IsBusinessResponseRejection(err) {
		return false
	}
	var slRej *protocol.ShortlinkRejectedError
	if errors.As(err, &slRej) {
		return true
	}
	var slResp *protocol.ShortlinkResponseError
	if errors.As(err, &slResp) {
		return slResp.Stage != "mmtls_records"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "deadline exceeded") ||
		strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "httpdns") {
		return false
	}
	return strings.Contains(msg, "appdata decrypt/parse failed") ||
		strings.Contains(msg, "response decrypt failed") ||
		strings.Contains(msg, "empty shortlink response") ||
		strings.Contains(msg, "did not contain application data")
}

func (a *App) tryRefreshLoginBuffer(ctx context.Context, acc *store.WechatAccount) (bool, string) {
	if acc == nil || acc.Credentials == nil {
		return false, "no stored credentials"
	}
	creds := protocol.CredentialsFromMap(acc.Credentials)
	provider := creds.EffectiveProvider()
	refreshCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	var errs []string
	if creds.CanFetchBuffer(2 * time.Minute) {
		lb, err := a.qr.LoginBuffers().FetchLoginBuffer(refreshCtx, creds)
		if err == nil && lb != "" && lb != acc.LoginBuffer {
			if _, same := a.sameAccountAuthorization(ctx, acc); !same {
				return false, "account authorization changed during refresh"
			}
			acc.LoginBuffer = lb
			_ = a.db.SetAccountCredential(context.WithoutCancel(ctx), acc.ID, lb, creds.ToMap())
			log.Printf("[loginBufferRefresh] account %d (%s) fetched fresh login_buffer via active %s credential", acc.ID, acc.OpenID, provider)
			return true, ""
		}
		if err != nil {
			errs = append(errs, "fetch_login_buffer: "+err.Error())
		}
	}
	if creds.CanRefresh() {
		res, err := a.qr.RefreshLoginBuffer(refreshCtx, creds)
		if _, same := a.sameAccountAuthorization(ctx, acc); !same {
			return false, "account authorization changed during refresh"
		}
		if res.Refreshed {
			acc.Credentials = res.Credentials.ToMap()
			lb := acc.LoginBuffer
			if res.LoginBuffer != "" {
				lb = res.LoginBuffer
				acc.LoginBuffer = lb
			}
			_ = a.db.SetAccountCredential(context.WithoutCancel(ctx), acc.ID, lb, acc.Credentials)
			a.clearUALBackoff(acc.ID)
			a.clearRenewalFailure(acc.ID)
		}
		if err == nil && res.LoginBuffer != "" {
			log.Printf("[loginBufferRefresh] account %d (%s) refreshed login_buffer via %s renewal", acc.ID, acc.OpenID, provider)
			return true, ""
		}
		if err != nil {
			errs = append(errs, provider+"_refresh: "+err.Error())
		}
	} else {
		errs = append(errs, provider+"_refresh: missing renewal credential")
	}
	return false, strings.Join(errs, "; ")
}

func (a *App) retryWithFreshLoginBuffer(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any, call wxappCall, origErr error, priorDiag ...string) (map[string]any, error) {
	refreshed, refreshReason := a.tryRefreshLoginBuffer(ctx, acc)
	if refreshed {
		_ = a.db.InvalidateAllSessions(ctx, acc.ID)
		result, retryErr := call(ctx, acc, appID, payload)
		if retryErr == nil {
			_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
			return result, nil
		}
		if !isLoginBufferExpiredErr(retryErr) {
			return nil, retryErr
		}
		origErr = retryErr
		refreshReason = "refreshed login_buffer still rejected"
	}
	if _, same := a.sameAccountAuthorization(ctx, acc); !same {
		log.Printf("[invokeWXApp] 账号 %d (%s) 在重试期间已完成重扫更新，放弃旧请求失效标记", acc.ID, acc.OpenID)
		return nil, errors.New("account authorization changed concurrently; please retry")
	}
	var parts []string
	for _, d := range priorDiag {
		if d != "" {
			parts = append(parts, d)
		}
	}
	if origErr != nil {
		parts = append(parts, origErr.Error())
	}
	if refreshReason != "" {
		parts = append(parts, refreshReason)
	}
	detail := strings.Join(parts, "; ")
	log.Printf("[invokeWXApp] 账号 %d (%s) 微信凭据已失效: %s", acc.ID, acc.OpenID, detail)
	a.setAccountExpired(ctx, acc)
	a.notifyAccountRescanAsync(acc)
	return nil, accountExpiredError{openid: acc.OpenID, detail: detail}
}

func (a *App) invokeWXApp(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any, call wxappCall) (map[string]any, error) {
	return a.invokeWXAppWithMode(ctx, acc, appID, payload, false, call)
}

func (a *App) invokeWXAppWithMode(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any, isH5 bool, call wxappCall) (map[string]any, error) {
	proxy := a.cfg.TCPProxy
	ctx, cancel := context.WithTimeout(ctx, 24*time.Second)
	defer cancel()

	result, err := call(ctx, acc, appID, payload)
	if err == nil {
		if acc.Status == nil || (*acc.Status != "alive" && *acc.Status != "session_only") {
			if _, same := a.sameAccountAuthorization(ctx, acc); same {
				_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
			}
		}
		return result, nil
	}
	if _, same := a.sameAccountAuthorization(ctx, acc); !same {
		return nil, errors.New("account authorization changed concurrently; please retry")
	}
	if isH5 && (acc.ScanChannel() == "pcmgr" || (acc.Status != nil && *acc.Status == "session_only")) {
		// An H5 failure is not an account health check for native-only or session-only
		// accounts (#215): leave authorization maintenance to keepalive / MiniProgram calls.
		return nil, err
	}
	if isNonRetryableBizErr(err) {
		return nil, err
	}
	if isLoginBufferExpiredErr(err) {
		return a.retryWithFreshLoginBuffer(ctx, acc, appID, payload, call, err)
	}
	if protocol.IsH5AuthorizationAttempt(err) {
		return nil, err
	}
	// Fresh-session guard (v0.3.11 #167): hold off from destroying a freshly
	// verified (<2m) session on a single transient ShortLink application -14.
	if protocol.IsApplicationRequestRejection(err) && a.pool.ShouldHoldFreshSessionOnAppReject(acc.ID, proxy) {
		log.Printf("[invokeWXApp] 账号 %d (%s) 刚验证成功的会话出现单次 -14，保留会话不触发破坏性重建", acc.ID, acc.OpenID)
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, err
	}

	firstDiag := err.Error()

	var slRej *protocol.ShortlinkRejectedError
	if !protocol.IsBusinessResponseRejection(err) && !errors.As(err, &slRej) {
		if pskErr := a.pool.RefreshSessionPSK(ctx, acc.ID, proxy); pskErr == nil {
			log.Printf("[invokeWXApp] 账号 %d (%s) 调用失败(%v)，已匿名续期 MMTLS PSK 并重试", acc.ID, acc.OpenID, err)
			result, err = call(ctx, acc, appID, payload)
			if err == nil {
				if acc.Status == nil || *acc.Status != "session_only" {
					_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
				}
				return result, nil
			}
			if isNonRetryableBizErr(err) || protocol.IsH5AuthorizationAttempt(err) {
				return nil, err
			}
			if isLoginBufferExpiredErr(err) {
				return a.retryWithFreshLoginBuffer(ctx, acc, appID, payload, call, err, firstDiag)
			}
			firstDiag = err.Error()
		}
	}
	if ctx.Err() != nil || !shouldRebuildSession(err) {
		return nil, err
	}

	var autoAuthDiag string
	if autoErr := a.pool.TryNativeAutoAuth(ctx, acc.ID, proxy); autoErr == nil {
		a.clearNativeBackoff(acc.ID)
		a.clearRenewalFailure(acc.ID)
		log.Printf("[invokeWXApp] 账号 %d (%s) 原生 AutoAuth(3198) 密钥轮换成功，重试业务调用", acc.ID, acc.OpenID)
		result, err = call(ctx, acc, appID, payload)
		if err == nil {
			if acc.Status == nil || *acc.Status != "session_only" {
				_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
			}
			return result, nil
		}
		if isNonRetryableBizErr(err) || protocol.IsH5AuthorizationAttempt(err) {
			return nil, err
		}
		if isLoginBufferExpiredErr(err) {
			return a.retryWithFreshLoginBuffer(ctx, acc, appID, payload, call, err, firstDiag)
		}
		autoAuthDiag = "post_autoauth: " + err.Error()
	} else {
		autoAuthDiag = "autoauth: " + autoErr.Error()
		log.Printf("[invokeWXApp] 账号 %d (%s) 原生 AutoAuth 未恢复(%v)，回退 login_buffer 重建", acc.ID, acc.OpenID, autoErr)
	}
	if ctx.Err() != nil {
		return nil, err
	}

	log.Printf("[invokeWXApp] 账号 %d (%s) 业务调用失败: %v，清理失效会话并尝试重建", acc.ID, acc.OpenID, err)
	_ = a.db.InvalidateAllSessions(ctx, acc.ID)

	result, err = call(ctx, acc, appID, payload)
	if err == nil {
		_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
		return result, nil
	}
	if protocol.IsH5AuthorizationAttempt(err) {
		return nil, err
	}

	log.Printf("[invokeWXApp] 账号 %d (%s) 重建会话后依然失败: %v", acc.ID, acc.OpenID, err)
	if isLoginBufferExpiredErr(err) {
		return a.retryWithFreshLoginBuffer(ctx, acc, appID, payload, call, err, firstDiag, autoAuthDiag)
	}

	var appRej *protocol.ShortlinkRejectedError
	if ctx.Err() == nil && errors.As(err, &appRej) {
		if result, freshErr := a.retryWithFreshLoginBufferOnly(ctx, acc, appID, payload, call); freshErr == nil {
			return result, nil
		} else if protocol.IsH5AuthorizationAttempt(freshErr) {
			return nil, freshErr
		}
	}

	return nil, err
}

func (a *App) retryWithFreshLoginBufferOnly(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any, call wxappCall) (map[string]any, error) {
	if acc == nil || acc.Credentials == nil {
		return nil, errors.New("no stored credentials")
	}
	creds := protocol.CredentialsFromMap(acc.Credentials)
	if !creds.CanFetchBuffer(2 * time.Minute) {
		return nil, errors.New("credential cannot fetch login_buffer without renewal")
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lb, err := a.qr.LoginBuffers().FetchLoginBuffer(fetchCtx, creds)
	if err != nil {
		return nil, err
	}
	if lb == "" || lb == acc.LoginBuffer {
		return nil, errors.New("fresh login_buffer unavailable")
	}
	fresh := *acc
	fresh.LoginBuffer = lb
	_ = a.db.InvalidateAllSessions(ctx, acc.ID)
	result, err := call(ctx, &fresh, appID, payload)
	if err != nil {
		return nil, err
	}
	if err := a.db.SetAccountCredential(context.WithoutCancel(ctx), acc.ID, lb, acc.Credentials); err != nil {
		log.Printf("[invokeWXApp] 账号 %d (%s) 新 login_buffer 验证成功但持久化失败: %v", acc.ID, acc.OpenID, err)
	}
	_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
	acc.LoginBuffer = lb
	log.Printf("[invokeWXApp] 账号 %d (%s) 应用层持续拒绝，已拉取新 login_buffer 重建会话并恢复", acc.ID, acc.OpenID)
	return result, nil
}

func (a *App) invokeGetCode(ctx context.Context, acc *store.WechatAccount, appID string, _ map[string]any) (map[string]any, error) {
	normID := strings.ToLower(strings.TrimSpace(appID))
	if label, denied := builtinNonMiniProgramAppIDs[normID]; denied {
		return nil, errors.New("non-miniprogram AppID denied for /wxapp/getCode (" + label + "); use /wx/h5code instead")
	}
	return a.pool.GetCode(ctx, acc.LoginBuffer, appID, acc.ID, a.cfg.TCPProxy)
}

func (a *App) invokeGetPhoneNumber(ctx context.Context, acc *store.WechatAccount, appID string, _ map[string]any) (map[string]any, error) {
	return a.pool.GetPhoneNumber(ctx, acc.LoginBuffer, appID, acc.ID, a.cfg.TCPProxy)
}

func (a *App) invokeOperateWXData(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any) (map[string]any, error) {
	return a.pool.OperateWXData(ctx, acc.LoginBuffer, appID, payload, acc.ID, a.cfg.TCPProxy)
}

func refreshOut(acc *store.WechatAccount, status string) map[string]any {
	return map[string]any{"id": acc.ID, "openid": acc.OpenID, "uin": acc.UIN, "nickname": acc.Nickname, "status": status}
}

func pickNickname(userInfo map[string]any, fallback string) string {
	for _, k := range []string{"nick_name", "nickname", "nickName"} {
		if s := stringFromAny(userInfo[k]); s != "" {
			return s
		}
	}
	return fallback
}

func pickAvatarURL(userInfo map[string]any) string {
	for _, k := range []string{"head_img_url", "head_url", "headimgurl", "avatar"} {
		if s := stringFromAny(userInfo[k]); s != "" {
			return s
		}
	}
	return ""
}

func (a *App) resolveAvatar(ctx context.Context, openid string, userInfo map[string]any) string {
	u := pickAvatarURL(userInfo)
	if u == "" {
		return ""
	}
	dest := a.resources.avatarPath(openid)
	if downloadAvatar(ctx, u, dest, a.cfg.AvatarTimeout) {
		return dest
	}
	return u
}

func downloadAvatar(ctx context.Context, url, dest string, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode != 200 || !looksLikeImage(data) {
		return false
	}
	_ = os.MkdirAll(filepath.Dir(dest), 0o755)
	return os.WriteFile(dest, data, 0o644) == nil
}

func looksLikeImage(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	magics := [][]byte{{0xff, 0xd8, 0xff}, {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("GIF87a"), []byte("GIF89a")}
	for _, m := range magics {
		if strings.HasPrefix(string(data), string(m)) {
			return true
		}
	}
	return false
}

func (a *App) getQRSession(id string) *qr.Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.qrSessions[id]
}

func (a *App) dropQRSession(id string) {
	a.mu.Lock()
	sess := a.qrSessions[id]
	delete(a.qrSessions, id)
	delete(a.qrSessionTargetAccount, id)
	a.mu.Unlock()
	if sess != nil && sess.TryLockConfirm() {
		sess.Close()
		sess.UnlockConfirm()
	}
	_ = os.Remove(a.resources.qrPath(id))
}

func (a *App) pruneQR() {
	a.mu.Lock()
	var drop []*qr.Session
	for sid, sess := range a.qrSessions {
		if sess.Age() > a.cfg.QRSessionTTL {
			drop = append(drop, sess)
			delete(a.qrSessions, sid)
			delete(a.qrSessionTargetAccount, sid)
		}
	}
	a.mu.Unlock()
	for _, sess := range drop {
		if sess.TryLockConfirm() {
			sess.Close()
			sess.UnlockConfirm()
		}
		_ = os.Remove(a.resources.qrPath(sess.ID))
	}
}

func (a *App) cleanupQR(keep map[string]bool) {
	files, _ := filepath.Glob(filepath.Join(a.resources.QR, "*.jpg"))
	for _, f := range files {
		sid := strings.TrimSuffix(filepath.Base(f), ".jpg")
		if !keep[sid] {
			_ = os.Remove(f)
		}
	}
}

func terminalQR(status string) bool {
	return status == "expired" || status == "cancelled"
}

type apiEnvelope struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	writeRawJSON(w, status, apiEnvelope{
		Code: 0,
		Msg:  "success",
		Data: v,
	})
}

func writeRawJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeCallbackError(w http.ResponseWriter, err error) bool {
	var callback *qr.AppstoreCallbackError
	if errors.As(err, &callback) {
		data := map[string]any{
			"stage":                "appstore_oauth_callback",
			"retryable":            false,
			"upstream_http_status": callback.Status,
			"redirected":           callback.Redirected,
		}
		if callback.Code != 0 {
			data["upstream_code"] = callback.Code
		}
		writeRawJSON(w, http.StatusUnprocessableEntity, apiEnvelope{
			Code: http.StatusUnprocessableEntity,
			Msg:  callback.Error(),
			Data: data,
		})
		return true
	}
	var gaCallback *gameassist.CallbackError
	if errors.As(err, &gaCallback) {
		hint := ""
		switch gaCallback.Code {
		case -105:
			hint = "（账号存在登录风险，需先用官方客户端确认账号状态）"
		case -107:
			hint = "（设备标识校验未通过或未授权）"
		case -109:
			hint = "（参数校验未通过）"
		}
		msg := fmt.Sprintf("手游助手授权回调被拒绝（HTTP %d", gaCallback.Status)
		if gaCallback.Code != 0 {
			msg += fmt.Sprintf("，code=%d", gaCallback.Code)
		}
		msg += "）" + hint + "，账号未保存（请重新扫码）"
		data := map[string]any{
			"stage":                "gameassist_oauth_callback",
			"retryable":            false,
			"upstream_http_status": gaCallback.Status,
			"upstream_code":        gaCallback.Code,
		}
		if gaCallback.Reason != "" {
			data["upstream_reason"] = gaCallback.Reason
		}
		writeRawJSON(w, http.StatusUnprocessableEntity, apiEnvelope{
			Code: http.StatusUnprocessableEntity,
			Msg:  msg,
			Data: data,
		})
		return true
	}
	var gaRejected *gameassist.ExchangeRejectedError
	if errors.As(err, &gaRejected) {
		writeRawJSON(w, http.StatusUnprocessableEntity, apiEnvelope{
			Code: http.StatusUnprocessableEntity,
			Msg:  fmt.Sprintf("手游助手授权换票被拒绝（code=%d），账号未保存（请重新扫码）", gaRejected.Code),
			Data: map[string]any{
				"stage":         "gameassist_oauth_callback",
				"retryable":     false,
				"upstream_code": gaRejected.Code,
			},
		})
		return true
	}
	return false
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeRawJSON(w, status, apiEnvelope{
		Code: status,
		Msg:  detail,
		Data: nil,
	})
}

func (a *App) requestPublicOrigin(r *http.Request) string {
	if domain := strings.TrimRight(strings.TrimSpace(a.cfg.WebDomain), "/"); domain != "" {
		if !strings.HasPrefix(domain, "http://") && !strings.HasPrefix(domain, "https://") {
			domain = "https://" + domain
		}
		return domain
	}
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if idx := strings.Index(host, ","); idx >= 0 {
		host = strings.TrimSpace(host[:idx])
	}
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return ""
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if idx := strings.Index(proto, ","); idx >= 0 {
		proto = strings.TrimSpace(proto[:idx])
	}
	if proto != "http" && proto != "https" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	return proto + "://" + host
}

func (a *App) serveHTMLPage(w http.ResponseWriter, r *http.Request, path, fallback string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var content string
	if raw, err := os.ReadFile(path); err == nil {
		content = string(raw)
	} else {
		content = fallback
	}
	if strings.Contains(content, "{{PUBLIC_ORIGIN}}") {
		origin := html.EscapeString(a.requestPublicOrigin(r))
		content = strings.ReplaceAll(content, "{{PUBLIC_ORIGIN}}", origin)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(content))
}

func (a *App) serveStaticIcon(filename, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		p := filepath.Join(a.resources.Static, filename)
		if _, err := os.Stat(p); err != nil {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=604800")
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		http.ServeFile(w, r, p)
	}
}

func serveFileOrText(w http.ResponseWriter, r *http.Request, path, fallback string) {
	w.Header().Set("Cache-Control", "no-store")
	if _, err := os.Stat(path); err == nil {
		http.ServeFile(w, r, path)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(fallback))
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func stringPtrMaybe(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (a *App) handleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	accounts, err := a.db.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	bindings, _ := a.db.ListWxPusherBindingsMap(r.Context())
	gzhInfoMap, _ := a.db.ListGzhBindingSummaryMap(r.Context(), a.gzhBindTTLSeconds())
	scriptCounts, _ := a.db.ListEnabledScriptCountsByAccount(r.Context())
	out := make([]store.AccountPublic, 0, len(accounts))
	for _, acc := range accounts {
		pub := a.enrichAccountPublic(acc)
		if b := bindings[acc.ID]; b != nil && b.WxPusherUID != "" {
			pub.WxPusherBound = true
			pub.WxPusherUID = store.MaskWxPusherUID(b.WxPusherUID)
		}
		if gInfo, ok := gzhInfoMap[acc.ID]; ok {
			pub.GzhBound = gInfo.Active
			pub.GzhExpired = gInfo.Expired
			pub.GzhUnsubscribed = gInfo.Unsubscribed
			pub.GzhExpireAt = gInfo.ExpireAt
		}
		pub.EnabledScripts = scriptCounts[acc.ID]
		out = append(out, pub)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) purgeAccountCompletely(ctx context.Context, acc *store.WechatAccount) error {
	if acc == nil {
		return nil
	}
	unlock, lockErr := a.lockAccountOp(ctx, acc.ID)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	if err := a.db.DeleteAccountIfUnchanged(ctx, acc); err != nil {
		return err
	}
	if a.pool != nil {
		_ = a.pool.Invalidate(ctx, acc.ID, a.cfg.TCPProxy)
	}
	a.clearRejectedAccountDevice(acc.ID)
	a.clearRenewalFailure(acc.ID)
	a.stopAccountSubscription(acc)
	a.mu.Lock()
	delete(a.ualFailUntil, acc.ID)
	delete(a.nativeFailUntil, acc.ID)
	delete(a.wxpSessions, acc.ID)
	delete(a.wxpLastTest, acc.ID)
	a.mu.Unlock()
	a.purgeRemoteRunnerAccountAsync(acc.OpenID)
	return nil
}

// POST /api/my/delete  (requires valid yyb_user session cookie + explicit confirmation phrase)
// Allows a user to permanently erase ONLY their own account and all associated records.
func (a *App) handleMyDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.getSessionAccount(w, r)
	if !ok {
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "无效的请求体")
		return
	}
	phrase := strings.TrimSpace(body.Confirm)
	if phrase != "确认删除" && phrase != "确认注销" && !strings.EqualFold(phrase, "DELETE") {
		writeError(w, http.StatusBadRequest, "请准确输入「确认删除」以完成二次确认")
		return
	}
	if err := a.purgeAccountCompletely(r.Context(), acc); err != nil {
		writeError(w, http.StatusInternalServerError, "注销删除账号失败："+err.Error())
		return
	}
	// Clear the user's browser session cookie immediately (preserve admin cookie if an admin happened to test /my).
	c := sessionCookie(r, "yyb_user", "", time.Now())
	c.MaxAge = -1
	http.SetCookie(w, c)
	log.Printf("[account] user self-deleted account id=%d openid=%s", acc.ID, store.MaskWxPusherUID(acc.OpenID))
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":  true,
		"redirect": "/scan",
		"message":  "账号及全部关联记录已彻底删除",
	})
}

func (a *App) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		AccountID         int64  `json:"account_id"`
		Ref               string `json:"ref"`
		ExpectedOpenID    string `json:"expected_openid"`
		ExpectedCreatedAt int64  `json:"expected_created_at"`
		ExpectedUpdatedAt int64  `json:"expected_updated_at"`
		ExpectedStatus    string `json:"expected_status"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.AccountID <= 0 {
		if rawID := strings.TrimSpace(r.URL.Query().Get("account_id")); rawID != "" {
			if parsed, pErr := strconv.ParseInt(rawID, 10, 64); pErr == nil && parsed > 0 {
				body.AccountID = parsed
			} else {
				writeError(w, http.StatusBadRequest, "invalid account_id")
				return
			}
		}
	}
	if body.Ref == "" {
		body.Ref = strings.TrimSpace(r.URL.Query().Get("ref"))
	}
	var (
		acc *store.WechatAccount
		err error
	)
	if body.AccountID > 0 {
		acc, err = a.db.GetAccount(r.Context(), body.AccountID)
		if err != nil {
			writeError(w, http.StatusNotFound, "account not found: #"+strconv.FormatInt(body.AccountID, 10))
			return
		}
	} else {
		if body.Ref == "" {
			writeError(w, http.StatusBadRequest, "account_id or ref is required")
			return
		}
		acc, err = a.db.ResolveAccount(r.Context(), body.Ref)
		if err != nil {
			writeError(w, http.StatusNotFound, "account not found: "+body.Ref)
			return
		}
	}
	curStatus := deref(acc.Status)
	if (body.ExpectedOpenID != "" && body.ExpectedOpenID != acc.OpenID) ||
		(body.ExpectedCreatedAt > 0 && body.ExpectedCreatedAt != acc.CreatedAt) ||
		(body.ExpectedUpdatedAt > 0 && body.ExpectedUpdatedAt != acc.UpdatedAt) ||
		(body.ExpectedStatus != "" && body.ExpectedStatus != curStatus) {
		writeError(w, http.StatusConflict, "账号状态或授权已变化，请刷新列表后重新确认")
		return
	}
	if err := a.purgeAccountCompletely(r.Context(), acc); err != nil {
		if errors.Is(err, store.ErrAccountAuthorizationChanged) || errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusConflict, "账号已变化或已被删除，请刷新列表后重新确认")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": acc.ID, "openid": acc.OpenID})
}

func (a *App) handleAdminRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	accounts, err := a.db.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		out = append(out, refreshOut(acc, a.refreshLiveness(r.Context(), acc)))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleMyStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	adminCookie, _ := getCookie(r, "yyb_admin")
	isAdmin := adminCookie != "" && a.webAuth.IsValidAdmin(adminCookie)

	token, _ := getCookie(r, "yyb_user")
	if token != "" {
		if sess, err := a.db.GetUserSession(r.Context(), token); err == nil && sess != nil {
			if acc, getErr := a.db.GetAccount(r.Context(), sess.WechatAccountID); getErr == nil && acc != nil {
				writeJSON(w, http.StatusOK, a.buildMyAccountPayload(r.Context(), acc, isAdmin, ""))
				return
			}
		}
	}
	if isAdmin {
		accounts, err := a.db.ListAccounts(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]store.AccountPublic, 0, len(accounts))
		for _, acc := range accounts {
			out = append(out, a.enrichAccountPublic(acc))
		}
		writeJSON(w, http.StatusOK, map[string]any{"is_admin": true, "accounts": out})
		return
	}
	writeError(w, http.StatusUnauthorized, "会话已过期，请重新扫码登录")
}

func getCookie(r *http.Request, name string) (string, error) {
	c, err := r.Cookie(name)
	if err != nil {
		return "", err
	}
	return c.Value, nil
}

func (a *App) handleMyAvatar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	token, _ := getCookie(r, "yyb_user")
	if token == "" {
		writeError(w, http.StatusUnauthorized, "未登录")
		return
	}
	sess, err := a.db.GetUserSession(r.Context(), token)
	if err != nil || sess == nil {
		writeError(w, http.StatusUnauthorized, "会话已过期")
		return
	}
	acc, err := a.db.GetAccount(r.Context(), sess.WechatAccountID)
	if err != nil || acc == nil {
		writeError(w, http.StatusNotFound, "账号不存在")
		return
	}
	a.serveAvatar(w, r, acc)
}

func sessionCookie(r *http.Request, name, value string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	}
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}
