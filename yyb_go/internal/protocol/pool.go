package protocol

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/store"
)

const pskRenewMarginSeconds int64 = 60

type Config struct {
	ShortlinkTimeout        time.Duration
	LoginTimeout            time.Duration
	SessionTTL              time.Duration
	DNSCacheTTL             time.Duration
	MaxShortlinkConcurrency int
	MaxLoginConcurrency     int
	TCPProxy                string
	TCPProxyFallbackDirect  bool
}

func DefaultConfig() Config {
	return Config{
		ShortlinkTimeout:        8 * time.Second,
		LoginTimeout:            30 * time.Second,
		SessionTTL:              7 * 24 * time.Hour,
		DNSCacheTTL:             30 * time.Minute,
		MaxShortlinkConcurrency: 1000,
		MaxLoginConcurrency:     32,
		TCPProxyFallbackDirect:  true,
	}
}

type WmpfSession struct {
	Session          AppSession
	AutoAuth         AutoAuthState
	PSK              pskEntry
	ShortlinkTargets []Target
	CreatedAt        time.Time
	TCPProxy         string
}

type Pool struct {
	cfg        Config
	db         *store.DB
	deviceSeed string

	mu       sync.Mutex
	locks    map[string]*sync.Mutex
	nextSlot map[int64]time.Time

	loginSem     chan struct{}
	shortlinkSem chan struct{}
}

func NewPool(cfg Config, db *store.DB) *Pool {
	def := DefaultConfig()
	if cfg.ShortlinkTimeout == 0 {
		cfg.ShortlinkTimeout = def.ShortlinkTimeout
	}
	if cfg.LoginTimeout == 0 {
		cfg.LoginTimeout = def.LoginTimeout
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = def.SessionTTL
	}
	if cfg.DNSCacheTTL == 0 {
		cfg.DNSCacheTTL = def.DNSCacheTTL
	}
	if cfg.MaxShortlinkConcurrency == 0 {
		cfg.MaxShortlinkConcurrency = def.MaxShortlinkConcurrency
	}
	if cfg.MaxLoginConcurrency == 0 {
		cfg.MaxLoginConcurrency = def.MaxLoginConcurrency
	}
	var seed string
	if db != nil {
		seed, _ = db.EnsureDeviceSeed(context.Background())
	}
	return &Pool{
		cfg:          cfg,
		db:           db,
		deviceSeed:   seed,
		locks:        map[string]*sync.Mutex{},
		nextSlot:     map[int64]time.Time{},
		loginSem:     make(chan struct{}, cfg.MaxLoginConcurrency),
		shortlinkSem: make(chan struct{}, cfg.MaxShortlinkConcurrency),
	}
}

func (p *Pool) GetCode(ctx context.Context, loginBuffer, appID string, accountID int64, tcpProxy string) (map[string]any, error) {
	return p.run(ctx, loginBuffer, accountID, tcpProxy, func(ctx context.Context, st WmpfSession) (map[string]any, error) {
		hostAppID := st.Session.HostAppID
		if len(hostAppID) == 0 {
			hostAppID = hostAppIDDefault
		}
		plain := buildJSAPIPlaintext(st.Session.UIN, appID, jsLoginURL, jsLoginCmdID, nil, hostAppID, nil)
		envelope, err := buildTransferPacket(st.Session, plain)
		if err != nil {
			return nil, err
		}
		code, _, err := p.sendEnvelope(ctx, st, envelope)
		if err != nil {
			return nil, err
		}
		if len(code) == 0 {
			return nil, fmt.Errorf("wx.login returned empty code")
		}
		return map[string]any{"code": string(code), "errMsg": "login:ok"}, nil
	})
}

func (p *Pool) GetH5Code(ctx context.Context, loginBuffer, appID, redirectURI, scope, state string, accountID int64, tcpProxy string) (map[string]any, error) {
	callback, fullURL, resolvedScope, resolvedState, err := buildH5OAuthAuthorizeURL(appID, redirectURI, scope, state)
	if err != nil {
		return nil, err
	}
	authURL := strings.TrimSuffix(fullURL, "#wechat_redirect")
	h5Mode := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_H5_MODE")))
	return p.run(ctx, loginBuffer, accountID, tcpProxy, func(ctx context.Context, st WmpfSession) (map[string]any, error) {
		// Default directly to independent iLink GetA8Key (cmd 5112, /ilink/ilinkapp/mm/ilinkgeta8key)
		// rather than sending a non-miniprogram Official Account AppID through wxaruntime_transfer
		// (0x0b41 / cmd 1254) first, which PC YYB rejects at outer_transfer and risks upstream
		// OAuth risk-control flags. Set YYB_H5_MODE=1254 or YYB_H5_MODE=auto to try cmd 1254 first.
		if h5Mode != "1254" && h5Mode != "auto" {
			return p.getH5CodeViaA8Key(ctx, st, appID, authURL, callback, resolvedScope, resolvedState)
		}
		hostAppID := st.Session.HostAppID
		if len(hostAppID) == 0 {
			hostAppID = hostAppIDDefault
		}
		reqBytes := buildH5OAuthRequest(fullURL)
		plain := buildJSAPIPlaintext(st.Session.UIN, appID, h5OAuthURL, h5OAuthCmdID, reqBytes, hostAppID, nil)
		envelope, err := buildTransferPacket(st.Session, plain)
		if err != nil {
			return nil, err
		}
		_, reply, err := p.sendEnvelope(ctx, st, envelope)
		if err != nil {
			// Only a pre-send dial failure or an authenticated application
			// rejection (-14, rejected before authorization ran) may be retried by
			// the generic recovery path. Anything else may already have consumed
			// the one-time authorization, so it is marked as an attempt and never
			// replayed (upstream v0.3.1 / v0.3.19, #178).
			return nil, wrapH5SendResult(err)
		}
		code, err := parseH5OAuthResult(reply, callback, resolvedState, 0)
		if err != nil {
			var h5Rej *ErrH5OAuthBusinessRejected
			if h5Mode != "1254" && errors.As(err, &h5Rej) && h5Rej.Depth == 0 {
				// Explicit business rejection without an issued code: safe to try the
				// independent A8Key route once (upstream falls back on -12028).
				log.Printf("[pool] account %d H5 cmd=1254 rejected at outer_transfer (ret=%d), trying A8Key(5112) fallback", accountID, h5Rej.Ret)
				a8Res, a8Err := p.getH5CodeViaA8Key(ctx, st, appID, authURL, callback, resolvedScope, resolvedState)
				if a8Err == nil {
					return a8Res, nil
				}
				return nil, &H5AuthorizationAttemptError{Cause: fmt.Errorf("%w; a8key fallback: %w", err, a8Err)}
			}
			return nil, &H5AuthorizationAttemptError{Cause: err}
		}
		return map[string]any{
			"code":         code,
			"appid":        appID,
			"scope":        resolvedScope,
			"state":        resolvedState,
			"redirect_uri": callback,
			"mode":         "h5_oauth_auto",
		}, nil
	})
}

func (p *Pool) GetPhoneNumber(ctx context.Context, loginBuffer, appID string, accountID int64, tcpProxy string) (map[string]any, error) {
	return p.run(ctx, loginBuffer, accountID, tcpProxy, func(ctx context.Context, st WmpfSession) (map[string]any, error) {
		plain := buildPhoneRequest(st.Session.UIN, appID, st.Session.HostAppID)
		envelope, err := buildTransferPacket(st.Session, plain)
		if err != nil {
			return nil, err
		}
		code, resp, err := p.sendEnvelope(ctx, st, envelope)
		if err != nil {
			return nil, err
		}
		return parseRawResponse(code, resp), nil
	})
}

func (p *Pool) OperateWXData(ctx context.Context, loginBuffer, appID string, payload map[string]any, accountID int64, tcpProxy string) (map[string]any, error) {
	return p.run(ctx, loginBuffer, accountID, tcpProxy, func(ctx context.Context, st WmpfSession) (map[string]any, error) {
		plain, err := buildOperateRequest(st.Session.UIN, appID, payload, st.Session.HostAppID)
		if err != nil {
			return nil, err
		}
		envelope, err := buildTransferPacket(st.Session, plain)
		if err != nil {
			return nil, err
		}
		code, resp, err := p.sendEnvelope(ctx, st, envelope)
		if err != nil {
			return nil, err
		}
		return parseRawResponse(code, resp), nil
	})
}

func (p *Pool) Invalidate(ctx context.Context, accountID int64, tcpProxy string) error {
	return p.db.InvalidateSession(ctx, accountID, effectiveProxy(tcpProxy, p.cfg.TCPProxy))
}

func (p *Pool) CheckLiveness(ctx context.Context, loginBuffer string, accountID int64, tcpProxy string) error {
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	_, err := p.state(ctx, loginBuffer, accountID, effective)
	return err
}

// WarmupLoginBuffer performs ManualAuth directly against a freshly scanned login_buffer
// before an account row is committed, returning the established WmpfSession (including UIN)
// so callers can match and upgrade existing accounts by WeChat UIN without duplicate rows.
func (p *Pool) WarmupLoginBuffer(ctx context.Context, loginBuffer, seedOpenID, tcpProxy string) (WmpfSession, error) {
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	if err := acquire(ctx, p.loginSem); err != nil {
		return WmpfSession{}, err
	}
	defer release(p.loginSem)
	loginCtx, cancel := context.WithTimeout(ctx, p.cfg.LoginTimeout)
	defer cancel()
	return p.loginAndSession(loginCtx, loginBuffer, seedOpenID, effective)
}

// SaveWarmedSession persists a WmpfSession produced by WarmupLoginBuffer onto accountID.
func (p *Pool) SaveWarmedSession(ctx context.Context, accountID int64, st WmpfSession, tcpProxy string) error {
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	uin := st.Session.UIN
	if uin > 0 {
		_ = p.db.SetAccountUIN(ctx, accountID, uin)
	}
	expiresAt := sessionExpiresAt(st, p.cfg.SessionTTL)
	if err := p.db.PutSession(ctx, accountID, &uin, st.toBlob(), expiresAt, effective); err != nil {
		return err
	}
	log.Printf("[pool] account %d ManualAuth warmed up (uin=%d, host=%s, psk_lifetime=%ds)", accountID, uin, string(st.Session.HostAppID), st.PSK.Lifetime)
	return nil
}

// RefreshSessionPSK renews only the outer MMTLS 0-RTT PSK ticket via an anonymous
// handshake while preserving the existing WeChat AppSession (SendKey/RecvKey/F9/UIN).
func (p *Pool) RefreshSessionPSK(ctx context.Context, accountID int64, tcpProxy string) error {
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	lock := p.lockFor(fmt.Sprintf("%d\x00%s", accountID, effective))
	lock.Lock()
	defer lock.Unlock()
	row, err := p.db.GetSessionAny(ctx, accountID, effective)
	if err != nil {
		return err
	}
	st, err := sessionFromBlob(row.SessionBlob)
	if err != nil {
		return err
	}
	_, err = p.refreshPSKLocked(ctx, st, accountID, effective)
	return err
}

// KeepSessionFresh ensures an active account has a cached WmpfSession and proactively
// renews the outer MMTLS PSK when it is within renewBefore of expiring, without
// touching WeChat when the existing PSK still has plenty of lifetime left.
func (p *Pool) KeepSessionFresh(ctx context.Context, loginBuffer string, accountID int64, tcpProxy string, renewBefore time.Duration) error {
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	row, err := p.db.GetSessionAny(ctx, accountID, effective)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if loginBuffer == "" {
				return nil
			}
			_, stateErr := p.state(ctx, loginBuffer, accountID, effective)
			return stateErr
		}
		return err
	}
	st, err := sessionFromBlob(row.SessionBlob)
	if err != nil {
		if loginBuffer == "" {
			return err
		}
		_, stateErr := p.state(ctx, loginBuffer, accountID, effective)
		return stateErr
	}
	now := time.Now().Unix()
	margin := int64(renewBefore.Seconds())
	if margin < pskRenewMarginSeconds {
		margin = pskRenewMarginSeconds
	}
	if st.PSK.PreSharedKey != "" && st.PSK.TicketEntry != "" && st.PSK.ExpiredAt > now+margin && row.ExpiresAt > now+margin {
		return nil
	}
	lock := p.lockFor(fmt.Sprintf("%d\x00%s", accountID, effective))
	lock.Lock()
	defer lock.Unlock()
	row, err = p.db.GetSessionAny(ctx, accountID, effective)
	if err != nil {
		return err
	}
	st, err = sessionFromBlob(row.SessionBlob)
	if err != nil {
		return err
	}
	now = time.Now().Unix()
	if st.PSK.PreSharedKey != "" && st.PSK.TicketEntry != "" && st.PSK.ExpiredAt > now+margin {
		// PSK itself is still fresh; just extend the local DB expires_at if it was capped earlier.
		uin := st.Session.UIN
		return p.db.PutSession(ctx, accountID, &uin, st.toBlob(), sessionExpiresAt(st, p.cfg.SessionTTL), effective)
	}
	_, err = p.refreshPSKLocked(ctx, st, accountID, effective)
	return err
}

func (p *Pool) minAccountGap() time.Duration {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("YYB_CODE_MIN_GAP")))
	if raw == "0" || raw == "off" || raw == "false" {
		return 0
	}
	if raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 && d <= 30*time.Second {
			return d
		}
	}
	return 3 * time.Second
}

func (p *Pool) paceAccount(ctx context.Context, accountID int64) error {
	gap := p.minAccountGap()
	if gap <= 0 || accountID <= 0 {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	target := now
	if next, ok := p.nextSlot[accountID]; ok && next.After(now) {
		target = next
	}
	p.nextSlot[accountID] = target.Add(gap)
	p.mu.Unlock()
	wait := time.Until(target)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (p *Pool) run(ctx context.Context, loginBuffer string, accountID int64, tcpProxy string, op func(context.Context, WmpfSession) (map[string]any, error)) (map[string]any, error) {
	if err := p.paceAccount(ctx, accountID); err != nil {
		return nil, err
	}
	effective := effectiveProxy(tcpProxy, p.cfg.TCPProxy)
	st, err := p.state(ctx, loginBuffer, accountID, effective)
	if err == nil {
		res, opErr := op(ctx, st)
		var h5Rej *ErrH5OAuthBusinessRejected
		var a8Rej *ErrH5A8KeyBusinessRejected
		var slRej *ShortlinkRejectedError
		var h5Attempt *H5AuthorizationAttemptError
		// An H5 authorization that may already have been sent is never replayed on
		// the direct egress (upstream v0.3.1: "授权发送后不再...删除缓存后切直连...再次发送").
		if opErr == nil || effective == "" || !p.cfg.TCPProxyFallbackDirect || opErr.Error() == "wx.login returned empty code" || errors.As(opErr, &h5Rej) || errors.As(opErr, &a8Rej) || errors.As(opErr, &slRej) || errors.As(opErr, &h5Attempt) {
			return res, opErr
		}
		_ = p.Invalidate(ctx, accountID, effective)
		err = opErr
	}
	if effective != "" && p.cfg.TCPProxyFallbackDirect && (err == nil || !strings.Contains(err.Error(), "ManualAuthResponse")) {
		st, err = p.state(ctx, loginBuffer, accountID, "")
		if err != nil {
			return nil, err
		}
		return op(ctx, st)
	}
	return nil, err
}

func isPSKUsable(psk pskEntry, now int64) bool {
	return psk.PreSharedKey != "" && psk.TicketEntry != "" && psk.ExpiredAt > now+pskRenewMarginSeconds
}

func (p *Pool) state(ctx context.Context, loginBuffer string, accountID int64, tcpProxy string) (WmpfSession, error) {
	if row, err := p.db.GetSessionAny(ctx, accountID, tcpProxy); err == nil {
		if st, parseErr := sessionFromBlob(row.SessionBlob); parseErr == nil {
			now := time.Now().Unix()
			if isPSKUsable(st.PSK, now) && row.ExpiresAt > now {
				return st, nil
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return WmpfSession{}, err
	}
	lock := p.lockFor(fmt.Sprintf("%d\x00%s", accountID, tcpProxy))
	lock.Lock()
	defer lock.Unlock()
	if row, err := p.db.GetSessionAny(ctx, accountID, tcpProxy); err == nil {
		if st, parseErr := sessionFromBlob(row.SessionBlob); parseErr == nil {
			now := time.Now().Unix()
			if isPSKUsable(st.PSK, now) {
				// Preserve existing AppSession & PSK and heal any old short expires_at cap.
				uin := st.Session.UIN
				_ = p.db.PutSession(ctx, accountID, &uin, st.toBlob(), sessionExpiresAt(st, p.cfg.SessionTTL), tcpProxy)
				return st, nil
			}
			// AppSession is still intact; refresh only the outer anonymous MMTLS PSK
			// so we do not discard a live WeChat session or replay an old login_buffer.
			return p.refreshPSKLocked(ctx, st, accountID, tcpProxy)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return WmpfSession{}, err
	}
	acc, err := p.db.GetAccount(ctx, accountID)
	if err != nil {
		return WmpfSession{}, err
	}
	if err = acquire(ctx, p.loginSem); err != nil {
		return WmpfSession{}, err
	}
	defer release(p.loginSem)
	loginCtx, cancel := context.WithTimeout(ctx, p.cfg.LoginTimeout)
	defer cancel()
	st, err := p.loginAndSession(loginCtx, loginBuffer, acc.OpenID, tcpProxy)
	if err != nil {
		return WmpfSession{}, err
	}
	uin := st.Session.UIN
	_ = p.db.SetAccountUIN(ctx, acc.ID, uin)
	expiresAt := sessionExpiresAt(st, p.cfg.SessionTTL)
	blob := st.toBlob()
	if err = p.db.PutSession(ctx, accountID, &uin, blob, expiresAt, tcpProxy); err != nil {
		return WmpfSession{}, err
	}
	log.Printf("[pool] account %d ManualAuth succeeded (uin=%d, psk_lifetime=%ds, session_expires_at=%d)", accountID, uin, st.PSK.Lifetime, expiresAt)
	return st, nil
}

func (p *Pool) refreshPSKLocked(ctx context.Context, st WmpfSession, accountID int64, tcpProxy string) (WmpfSession, error) {
	if err := acquire(ctx, p.loginSem); err != nil {
		return WmpfSession{}, err
	}
	defer release(p.loginSem)
	loginCtx, cancel := context.WithTimeout(ctx, p.cfg.LoginTimeout)
	defer cancel()
	psk, shortTargets, err := p.fetchFreshPSK(loginCtx, tcpProxy)
	if err != nil {
		return WmpfSession{}, err
	}
	st.PSK = psk
	st.ShortlinkTargets = shortTargets
	st.CreatedAt = time.Now()
	st.TCPProxy = tcpProxy
	uin := st.Session.UIN
	expiresAt := sessionExpiresAt(st, p.cfg.SessionTTL)
	if err = p.db.PutSession(ctx, accountID, &uin, st.toBlob(), expiresAt, tcpProxy); err != nil {
		return WmpfSession{}, err
	}
	log.Printf("[pool] account %d refreshed MMTLS PSK (preserving AppSession, lifetime=%ds)", accountID, psk.Lifetime)
	return st, nil
}

func (p *Pool) fetchFreshPSK(ctx context.Context, tcpProxy string) (pskEntry, []Target, error) {
	nodeTimeout := min(8*time.Second, p.cfg.LoginTimeout)
	targets, err := getLonglinkTargets(ctx, nodeTimeout, p.cfg.DNSCacheTTL)
	if err != nil {
		return pskEntry{}, nil, fmt.Errorf("HTTPDNS LongLink failed: %w", err)
	}
	targets = orderLonglinkTargets(targets, 6)
	var last error
	for _, t := range targets {
		if ctx.Err() != nil {
			if last == nil {
				last = ctx.Err()
			}
			break
		}
		mc, err := connectMmtls(ctx, t, nodeTimeout, tcpProxy, p.cfg.TCPProxyFallbackDirect)
		if err != nil {
			last = err
			continue
		}
		psks, err := mc.extractPSKs()
		mc.close()
		if err != nil {
			last = err
			continue
		}
		psk, ok := pickAccessPSK(psks)
		if !ok {
			last = fmt.Errorf("MMTLS handshake finished but no access PSK was issued")
			continue
		}
		shortTargets := getShortlinkTargets(ctx, p.cfg.ShortlinkTimeout, p.cfg.DNSCacheTTL)
		return psk, shortTargets, nil
	}
	if last == nil {
		last = fmt.Errorf("no LongLink candidates")
	}
	return pskEntry{}, nil, fmt.Errorf("all LongLink candidates failed for PSK refresh: %w", last)
}

func (p *Pool) lockFor(key string) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.locks[key]; l != nil {
		return l
	}
	l := &sync.Mutex{}
	p.locks[key] = l
	return l
}

func (p *Pool) loginAndSession(ctx context.Context, loginBuffer, openID, tcpProxy string) (WmpfSession, error) {
	if loginBuffer == "" {
		return WmpfSession{}, fmt.Errorf("login_buffer is empty")
	}
	nodeTimeout := min(8*time.Second, p.cfg.LoginTimeout)
	targets, err := getLonglinkTargets(ctx, nodeTimeout, p.cfg.DNSCacheTTL)
	if err != nil {
		return WmpfSession{}, fmt.Errorf("HTTPDNS LongLink failed: %w", err)
	}
	targets = orderLonglinkTargets(targets, 6)
	meta, err := parseLoginBuffer(loginBuffer)
	if err != nil {
		return WmpfSession{}, err
	}
	appDeviceID := stableAppDeviceID(p.deviceSeed, openID, meta.DeviceID)
	var last error
	for _, t := range targets {
		if ctx.Err() != nil {
			if last == nil {
				last = ctx.Err()
			}
			break
		}
		mc, err := connectMmtls(ctx, t, nodeTimeout, tcpProxy, p.cfg.TCPProxyFallbackDirect)
		if err != nil {
			last = err
			continue
		}
		temp := &manualAuthTemp{}
		body, err := buildLoginBody(loginBuffer, meta.DeviceID, appDeviceID, temp)
		if err != nil {
			mc.close()
			return WmpfSession{}, err
		}
		if err = mc.sendApp(cmdManualAuth, body); err != nil {
			mc.close()
			last = err
			continue
		}
		resp, err := mc.recvApp()
		if err != nil {
			mc.close()
			last = err
			continue
		}
		if resp.Cmd != cmdManualAuth {
			mc.close()
			last = fmt.Errorf("manualauth failed: cmd=%d", resp.Cmd)
			continue
		}
		mar, err := parseLoginResponse(resp.Body, temp)
		if err != nil {
			mc.close()
			last = err
			continue
		}
		appSess, err := extractSession(mar)
		if err != nil {
			mc.close()
			// 上游已明确返回 ManualAuthResponse 业务拒绝/无会话块，无需继续轮询全部 6 个 LongLink IP
			if strings.Contains(err.Error(), "ManualAuthResponse") {
				return WmpfSession{}, err
			}
			last = err
			continue
		}
		appSess.DeviceID = meta.DeviceID
		appSess.HostAppID = meta.HostAppID
		autoAuth := autoAuthFromManualAuth(mar, appDeviceID)
		psks, err := mc.extractPSKs()
		mc.close()
		if err != nil {
			last = err
			continue
		}
		psk, ok := pickAccessPSK(psks)
		if !ok {
			last = fmt.Errorf("login finished but no access PSK was issued")
			continue
		}
		shortTargets := getShortlinkTargets(ctx, p.cfg.ShortlinkTimeout, p.cfg.DNSCacheTTL)
		return WmpfSession{
			Session:          appSess,
			AutoAuth:         autoAuth,
			PSK:              psk,
			ShortlinkTargets: shortTargets,
			CreatedAt:        time.Now(),
			TCPProxy:         tcpProxy,
		}, nil
	}
	if last == nil {
		last = fmt.Errorf("no LongLink candidates")
	}
	return WmpfSession{}, fmt.Errorf("all LongLink candidates failed: %w", last)
}

func (p *Pool) sendEnvelope(ctx context.Context, st WmpfSession, envelope []byte) ([]byte, []byte, error) {
	if err := acquire(ctx, p.shortlinkSem); err != nil {
		return nil, nil, err
	}
	defer release(p.shortlinkSem)
	reqCtx, cancel := context.WithTimeout(ctx, p.cfg.ShortlinkTimeout)
	defer cancel()
	fallback := p.cfg.TCPProxyFallbackDirect
	if st.TCPProxy != "" {
		fallback = false
	}
	return send0RTT(reqCtx, st.ShortlinkTargets, st.PSK, st.Session.RecvKey, envelope, p.cfg.ShortlinkTimeout, st.TCPProxy, fallback)
}

func acquire(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release(sem chan struct{}) {
	select {
	case <-sem:
	default:
	}
}

func effectiveProxy(req, def string) string {
	if req != "" {
		return req
	}
	return def
}

func sessionExpiresAt(st WmpfSession, ttl time.Duration) int64 {
	now := time.Now().Unix()
	exp := st.PSK.ExpiredAt
	ttlExp := now + int64(ttl.Seconds())
	if exp == 0 || exp > ttlExp {
		exp = ttlExp
	}
	return exp
}

func (st WmpfSession) toBlob() map[string]any {
	out := map[string]any{
		"session": map[string]any{
			"send_key":   encBytes(st.Session.SendKey),
			"recv_key":   encBytes(st.Session.RecvKey),
			"f9":         encBytes(st.Session.F9),
			"uin":        st.Session.UIN,
			"ticket":     encBytes(st.Session.Ticket),
			"device_id":  encBytes(st.Session.DeviceID),
			"host_appid": encBytes(st.Session.HostAppID),
		},
		"psk_entry":         st.PSK,
		"shortlink_targets": targetsToAny(st.ShortlinkTargets),
		"tcp_proxy":         st.TCPProxy,
	}
	if len(st.AutoAuth.Key) > 0 || len(st.AutoAuth.EncKey) > 0 || st.AutoAuth.AttemptedAt > 0 {
		out["auto_auth"] = map[string]any{
			"device":       encBytes(st.AutoAuth.Device),
			"key":          encBytes(st.AutoAuth.Key),
			"enc_key":      encBytes(st.AutoAuth.EncKey),
			"attempted_at": st.AutoAuth.AttemptedAt,
		}
	}
	return out
}

func sessionFromBlob(blob map[string]any) (WmpfSession, error) {
	sm, ok := blob["session"].(map[string]any)
	if !ok {
		return WmpfSession{}, fmt.Errorf("session_blob missing session")
	}
	pm, ok := blob["psk_entry"].(map[string]any)
	if !ok {
		return WmpfSession{}, fmt.Errorf("session_blob missing psk_entry")
	}
	st := WmpfSession{
		Session: AppSession{
			SendKey:   decBytes(sm["send_key"]),
			RecvKey:   decBytes(sm["recv_key"]),
			F9:        decBytes(sm["f9"]),
			UIN:       int64FromAny(sm["uin"]),
			Ticket:    decBytes(sm["ticket"]),
			DeviceID:  decBytes(sm["device_id"]),
			HostAppID: decBytes(sm["host_appid"]),
		},
		PSK: pskEntry{
			PSKType:      int(int64FromAny(pm["psk_type"])),
			PreSharedKey: stringAny(pm["pre_shared_key"]),
			TicketEntry:  stringAny(pm["ticket_entry"]),
			Lifetime:     int64FromAny(pm["lifetime"]),
			ExpiredAt:    int64FromAny(pm["expired_at"]),
		},
		ShortlinkTargets: targetsFromAny(blob["shortlink_targets"]),
		TCPProxy:         stringAny(blob["tcp_proxy"]),
		CreatedAt:        time.Now(),
	}
	if am, ok := blob["auto_auth"].(map[string]any); ok {
		st.AutoAuth = AutoAuthState{
			Device:      decBytes(am["device"]),
			Key:         decBytes(am["key"]),
			EncKey:      decBytes(am["enc_key"]),
			AttemptedAt: int64FromAny(am["attempted_at"]),
		}
	}
	if len(st.ShortlinkTargets) == 0 {
		st.ShortlinkTargets = []Target{{IP: "120.241.131.173", Port: 80}}
	}
	if len(st.Session.SendKey) == 0 || len(st.Session.RecvKey) == 0 || st.Session.UIN == 0 {
		return WmpfSession{}, fmt.Errorf("session_blob incomplete")
	}
	return st, nil
}

func encBytes(b []byte) map[string]any {
	if b == nil {
		b = []byte{}
	}
	return map[string]any{"__bytes__": hex.EncodeToString(b)}
}

func decBytes(v any) []byte {
	if m, ok := v.(map[string]any); ok {
		if s, ok := m["__bytes__"].(string); ok {
			b, _ := hex.DecodeString(s)
			return b
		}
	}
	if s, ok := v.(string); ok {
		return []byte(s)
	}
	return nil
}

func targetsToAny(ts []Target) [][]any {
	out := make([][]any, 0, len(ts))
	for _, t := range ts {
		out = append(out, []any{t.IP, t.Port})
	}
	return out
}

func targetsFromAny(v any) []Target {
	var out []Target
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	for _, it := range arr {
		pair, ok := it.([]any)
		if !ok || len(pair) < 2 {
			continue
		}
		out = append(out, Target{IP: stringAny(pair[0]), Port: int(int64FromAny(pair[1]))})
	}
	return out
}

func stringAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func int64FromAny(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	default:
		return 0
	}
}
