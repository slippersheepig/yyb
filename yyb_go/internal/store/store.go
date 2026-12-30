package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS wechat_accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    openid          TEXT    NOT NULL UNIQUE,
    uin             INTEGER,
    alias           TEXT,
    nickname        TEXT,
    avatar          TEXT,
    user_info       TEXT,
    login_buffer    TEXT    NOT NULL,
    credentials     TEXT,
    status          TEXT,
    jd_risk_url      TEXT,
    jd_risk_expire_at INTEGER,
    jd_cookie        TEXT,
    last_checked_at   INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wxacc_uin ON wechat_accounts(uin);

CREATE TABLE IF NOT EXISTS sessions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    uin               INTEGER,
    tcp_proxy         TEXT    NOT NULL DEFAULT '',
    session_blob      TEXT    NOT NULL,
    expires_at        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE(wechat_account_id, tcp_proxy)
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_sessions (
    session_token TEXT NOT NULL UNIQUE,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_token ON user_sessions(session_token);

CREATE TABLE IF NOT EXISTS features (
    code        INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS wx_bindings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    bind_code         TEXT    NOT NULL UNIQUE,
    gzh_openid        TEXT,
    created_at        INTEGER NOT NULL,
    bound_at          INTEGER,
    last_gzh_remind_at INTEGER NOT NULL DEFAULT 0,
    unsubscribed      INTEGER NOT NULL DEFAULT 0,
    unsubscribed_at   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_wxbind_code ON wx_bindings(bind_code);
CREATE INDEX IF NOT EXISTS idx_wxbind_uid ON wx_bindings(gzh_openid);
CREATE INDEX IF NOT EXISTS idx_wxbind_acc ON wx_bindings(wechat_account_id);

CREATE TABLE IF NOT EXISTS wx_messages (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    msg_type          TEXT    NOT NULL,
    content           TEXT    NOT NULL,
    is_read           INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wxmsg_acc ON wx_messages(wechat_account_id, is_read);

CREATE TABLE IF NOT EXISTS app_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wxpusher_bindings (
    wechat_account_id INTEGER PRIMARY KEY REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    wxpusher_uid      TEXT    NOT NULL,
    source            TEXT    NOT NULL DEFAULT '',
    bound_at          INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    last_risk_push_at INTEGER NOT NULL DEFAULT 0,
    last_scan_push_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_wxpusher_uid ON wxpusher_bindings(wxpusher_uid);

CREATE TABLE IF NOT EXISTS user_script_prefs (
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    script_key        TEXT    NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 0,
    updated_at        INTEGER NOT NULL,
    PRIMARY KEY (wechat_account_id, script_key)
);
CREATE INDEX IF NOT EXISTS idx_script_prefs_key ON user_script_prefs(script_key, enabled);

CREATE TABLE IF NOT EXISTS script_run_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    script_key        TEXT    NOT NULL,
    status            TEXT    NOT NULL,
    summary           TEXT    NOT NULL DEFAULT '',
    detail            TEXT    NOT NULL DEFAULT '',
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    started_at        INTEGER NOT NULL,
    finished_at       INTEGER NOT NULL,
    digest_pushed     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_script_logs_acc_key ON script_run_logs(wechat_account_id, script_key, finished_at DESC);
CREATE INDEX IF NOT EXISTS idx_script_logs_digest ON script_run_logs(digest_pushed, finished_at ASC);
`

var defaultFeatures = []Feature{
	{Code: 1001, Name: "getCode", Description: stringPtr("wx.login code"), Enabled: true},
	{Code: 1002, Name: "getPhoneNumber", Description: stringPtr("取手机号"), Enabled: true},
	{Code: 1003, Name: "operateWxData", Description: stringPtr("通用云函数代理"), Enabled: true},
}

type DB struct {
	sql *sql.DB
}

type WechatAccount struct {
	ID             int64          `json:"id"`
	OpenID         string         `json:"openid"`
	UIN            *int64         `json:"uin,omitempty"`
	Alias          *string        `json:"alias,omitempty"`
	Nickname       *string        `json:"nickname,omitempty"`
	Avatar         *string        `json:"avatar,omitempty"`
	UserInfo       map[string]any `json:"user_info,omitempty"`
	LoginBuffer    string         `json:"login_buffer,omitempty"`
	Credentials    map[string]any `json:"credentials,omitempty"`
	Status         *string        `json:"status,omitempty"`
	JdRiskURL      *string        `json:"jd_risk_url,omitempty"`
	JdRiskExpireAt *int64         `json:"jd_risk_expire_at,omitempty"`
	JdCookie       *string        `json:"jd_cookie,omitempty"`
	LastCheckedAt  *int64         `json:"last_checked_at,omitempty"`
	CreatedAt      int64          `json:"created_at"`
	UpdatedAt      int64          `json:"updated_at"`
}

var ErrAccountAuthorizationChanged = errors.New("account authorization changed")

type AccountPublic struct {
	ID             int64   `json:"id"`
	OpenID         string  `json:"openid"`
	ChannelOpenID  string  `json:"channel_openid,omitempty"`
	UIN            *int64  `json:"uin"`
	ScanChannel    string  `json:"scan_channel,omitempty"`
	Alias          *string `json:"alias"`
	Nickname       *string `json:"nickname"`
	Avatar         *string `json:"avatar"`
	Status         *string `json:"status"`
	RenewalHealth  string  `json:"renewal_health,omitempty"`
	JdRiskURL      *string `json:"jd_risk_url,omitempty"`
	JdRiskExpireAt *int64  `json:"jd_risk_expire_at,omitempty"`
	JdCookie       *string `json:"jd_cookie,omitempty"`
	LastCheckedAt  *int64  `json:"last_checked_at"`
	WxPusherBound   bool    `json:"wxpusher_bound"`
	WxPusherUID     string  `json:"wxpusher_uid,omitempty"`
	GzhBound        bool    `json:"gzh_bound"`
	GzhExpired      bool    `json:"gzh_expired,omitempty"`
	GzhUnsubscribed bool    `json:"gzh_unsubscribed,omitempty"`
	GzhExpireAt     int64   `json:"gzh_expire_at,omitempty"`
	EnabledScripts  int     `json:"enabled_scripts,omitempty"`
	CreatedAt       int64   `json:"created_at"`
	UpdatedAt       int64   `json:"updated_at"`
}

type GzhBindingInfo struct {
	Active         bool
	Expired        bool
	Unsubscribed   bool
	EverBound      bool
	GzhOpenID      string
	BoundAt        int64
	ExpireAt       int64
	UnsubscribedAt int64
	RemindedAt     int64
}

type ExpiringGzhAccount struct {
	Account  WechatAccount
	Binding  GzhBindingInfo
}

type ScriptRunLog struct {
	ID              int64  `json:"id"`
	WechatAccountID int64  `json:"wechat_account_id"`
	ScriptKey       string `json:"script_key"`
	Status          string `json:"status"`
	Summary         string `json:"summary"`
	Detail          string `json:"detail,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
	StartedAt       int64  `json:"started_at"`
	FinishedAt      int64  `json:"finished_at"`
	DigestPushed    bool   `json:"digest_pushed"`
}

type WxPusherBinding struct {
	WechatAccountID int64  `json:"wechat_account_id"`
	WxPusherUID     string `json:"wxpusher_uid"`
	Source          string `json:"source"`
	BoundAt         int64  `json:"bound_at"`
	UpdatedAt       int64  `json:"updated_at"`
	LastRiskPushAt  int64  `json:"last_risk_push_at"`
	LastScanPushAt  int64  `json:"last_scan_push_at"`
}

type SessionRow struct {
	ID              int64
	WechatAccountID int64
	UIN             *int64
	TCPProxy        string
	SessionBlob     map[string]any
	ExpiresAt       int64
	CreatedAt       int64
	UpdatedAt       int64
}

type Feature struct {
	Code        int     `json:"code"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Enabled     bool    `json:"enabled"`
}

type UserSession struct {
	SessionToken    string `json:"session_token"`
	WechatAccountID int64  `json:"wechat_account_id"`
	CreatedAt       int64  `json:"created_at"`
	ExpiresAt       int64  `json:"expires_at"`
}

type WxBinding struct {
	ID              int64   `json:"id"`
	WechatAccountID int64   `json:"wechat_account_id"`
	BindCode        string  `json:"bind_code"`
	GzhOpenID       *string `json:"gzh_openid,omitempty"`
	CreatedAt       int64   `json:"created_at"`
	BoundAt         *int64  `json:"bound_at,omitempty"`
}

type WxMessage struct {
	ID              int64  `json:"id"`
	WechatAccountID int64  `json:"wechat_account_id"`
	MsgType         string `json:"msg_type"`
	Content         string `json:"content"`
	IsRead          bool   `json:"is_read"`
	CreatedAt       int64  `json:"created_at"`
}

func Open(path string) (*DB, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err = db.ExecContext(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if path != ":memory:" {
		_, _ = db.ExecContext(ctx, "PRAGMA journal_mode=WAL")
	}
	_, _ = db.ExecContext(ctx, "PRAGMA synchronous=NORMAL")
	if _, err = db.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err = db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Safe idempotent migrations for pre-existing wx_bindings tables.
	_, _ = db.ExecContext(ctx, "ALTER TABLE wx_bindings ADD COLUMN last_gzh_remind_at INTEGER NOT NULL DEFAULT 0")
	_, _ = db.ExecContext(ctx, "ALTER TABLE wx_bindings ADD COLUMN unsubscribed INTEGER NOT NULL DEFAULT 0")
	_, _ = db.ExecContext(ctx, "ALTER TABLE wx_bindings ADD COLUMN unsubscribed_at INTEGER NOT NULL DEFAULT 0")
	out := &DB{sql: db}
	if err = out.EnsureDefaultFeatures(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err = out.EnsureDeviceSeed(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return out, nil
}

// EnsureDeviceSeed returns the persistent per-instance random hex seed used to
// derive isolated per-account protocol device identifiers across restarts.
func (db *DB) EnsureDeviceSeed(ctx context.Context) (string, error) {
	var existing string
	err := db.sql.QueryRowContext(ctx, "SELECT value FROM app_settings WHERE key='device_seed'").Scan(&existing)
	if err == nil && len(existing) >= 32 {
		return existing, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	seed, genErr := generateSessionToken()
	if genErr != nil {
		return "", genErr
	}
	now := time.Now().Unix()
	_, err = db.sql.ExecContext(ctx,
		"INSERT INTO app_settings(key, value, updated_at) VALUES('device_seed', ?, ?) ON CONFLICT(key) DO NOTHING",
		seed, now,
	)
	if err != nil {
		return "", err
	}
	if scanErr := db.sql.QueryRowContext(ctx, "SELECT value FROM app_settings WHERE key='device_seed'").Scan(&existing); scanErr == nil && existing != "" {
		return existing, nil
	}
	return seed, nil
}

func (db *DB) CreateUserSession(ctx context.Context, accountID int64, ttl time.Duration) (string, error) {
	token, err := generateSessionToken()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	expiresAt := now + int64(ttl.Seconds())
	_, err = db.sql.ExecContext(ctx,
		"INSERT INTO user_sessions(session_token, wechat_account_id, created_at, expires_at) VALUES(?,?,?,?)",
		token, accountID, now, expiresAt,
	)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (db *DB) GetUserSession(ctx context.Context, token string) (*UserSession, error) {
	row := db.sql.QueryRowContext(ctx,
		"SELECT session_token, wechat_account_id, created_at, expires_at FROM user_sessions WHERE session_token=? AND expires_at>?",
		token, time.Now().Unix(),
	)
	var s UserSession
	if err := row.Scan(&s.SessionToken, &s.WechatAccountID, &s.CreatedAt, &s.ExpiresAt); err != nil {
		return nil, err
	}
	return &s, nil
}

func (db *DB) DeleteUserSession(ctx context.Context, token string) error {
	_, err := db.sql.ExecContext(ctx, "DELETE FROM user_sessions WHERE session_token=?", token)
	return err
}

func (db *DB) PurgeExpiredUserSessions(ctx context.Context) (int64, error) {
	res, err := db.sql.ExecContext(ctx, "DELETE FROM user_sessions WHERE expires_at<=?", time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func generateSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (db *DB) Close() error {
	if db == nil || db.sql == nil {
		return nil
	}
	return db.sql.Close()
}

func (db *DB) EnsureDefaultFeatures(ctx context.Context) error {
	for _, f := range defaultFeatures {
		desc := nullableString(f.Description)
		if _, err := db.sql.ExecContext(ctx,
			"INSERT OR IGNORE INTO features(code, name, description, enabled) VALUES(?,?,?,1)",
			f.Code, f.Name, desc,
		); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) UpsertAccount(ctx context.Context, openid, loginBuffer string, alias, nickname, avatar *string, userInfo map[string]any, credentials map[string]any, status *string) (*WechatAccount, error) {
	now := time.Now().Unix()
	userJSON, err := marshalNullable(userInfo)
	if err != nil {
		return nil, err
	}
	credJSON, err := marshalNullable(credentials)
	if err != nil {
		return nil, err
	}
	_, err = db.sql.ExecContext(ctx,
		`INSERT INTO wechat_accounts
		(openid, login_buffer, alias, nickname, avatar, user_info, credentials, status, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(openid) DO UPDATE SET
		login_buffer=excluded.login_buffer, alias=excluded.alias, nickname=excluded.nickname,
		avatar=excluded.avatar, user_info=excluded.user_info, credentials=excluded.credentials,
		status=excluded.status, updated_at=excluded.updated_at`,
		openid, loginBuffer, nullableString(alias), nullableString(nickname), nullableString(avatar),
		userJSON, credJSON, nullableString(status), now, now,
	)
	if err != nil {
		return nil, err
	}
	return db.GetAccountByOpenID(ctx, openid)
}

func (db *DB) GetAccount(ctx context.Context, id int64) (*WechatAccount, error) {
	return db.scanAccount(db.sql.QueryRowContext(ctx, selectAccountSQL+" WHERE id=?", id))
}

func (db *DB) GetAccountByOpenID(ctx context.Context, openid string) (*WechatAccount, error) {
	return db.scanAccount(db.sql.QueryRowContext(ctx, selectAccountSQL+" WHERE openid=?", openid))
}

func (db *DB) GetAccountByUIN(ctx context.Context, uin int64) (*WechatAccount, error) {
	return db.scanAccount(db.sql.QueryRowContext(ctx, selectAccountSQL+" WHERE uin=?", uin))
}

func (db *DB) ResolveAccount(ctx context.Context, ref string) (*WechatAccount, error) {
	if ref == "" {
		return nil, sql.ErrNoRows
	}
	if isDigits(ref) {
		n, _ := strconv.ParseInt(ref, 10, 64)
		if acc, err := db.GetAccountByUIN(ctx, n); err == nil {
			return acc, nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return db.GetAccount(ctx, n)
	}
	acc, err := db.GetAccountByOpenID(ctx, ref)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return acc, err
	}
	// Fallback: if an existing account was upgraded in-place via PCMgr or QBBrowser
	// (keeping its original OpenID), allow resolving by "pcmgr:<account_id>" or "qbbrowser:<openid>".
	lowerRef := strings.ToLower(ref)
	if strings.HasPrefix(lowerRef, "pcmgr:") {
		wantID := strings.TrimSpace(ref[len("pcmgr:"):])
		if wantID != "" {
			if list, listErr := db.ListAccounts(ctx); listErr == nil {
				for _, item := range list {
					if pcmgrAccountIDString(item.Credentials) == wantID {
						return item, nil
					}
				}
			}
		}
	}
	if strings.HasPrefix(lowerRef, "qbbrowser:") {
		wantID := strings.TrimSpace(ref[len("qbbrowser:"):])
		if wantID != "" {
			if list, listErr := db.ListAccounts(ctx); listErr == nil {
				for _, item := range list {
					if qbbrowserIdentityString(item.Credentials) == wantID {
						return item, nil
					}
				}
			}
		}
	}
	return nil, sql.ErrNoRows
}

// FindAccountByUnionID searches existing accounts for a matching WeChat UnionID
// across user_info and PCMgr credential metadata.
func (db *DB) FindAccountByUnionID(ctx context.Context, unionID string) (*WechatAccount, error) {
	unionID = strings.TrimSpace(unionID)
	if unionID == "" {
		return nil, sql.ErrNoRows
	}
	list, err := db.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		if extractAccountUnionID(item) == unionID {
			return item, nil
		}
	}
	return nil, sql.ErrNoRows
}

// UpdateAccountInPlace updates an existing account row's credentials, login_buffer,
// profile, status, and UIN without altering its primary ID or OpenID (preserving
// downstream QingLong ref mappings and WxPusher bindings across scan channels).
func (db *DB) UpdateAccountInPlace(ctx context.Context, id int64, loginBuffer string, nickname, avatar *string, userInfo map[string]any, credentials map[string]any, status *string, uin *int64) (*WechatAccount, error) {
	existing, err := db.GetAccount(ctx, id)
	if err != nil {
		return nil, err
	}
	finalNick := nickname
	if finalNick == nil || *finalNick == "" {
		finalNick = existing.Nickname
	}
	finalAlias := existing.Alias
	if finalAlias == nil || *finalAlias == "" {
		finalAlias = finalNick
	}
	finalAvatar := avatar
	if finalAvatar == nil || *finalAvatar == "" {
		finalAvatar = existing.Avatar
	}
	finalUIN := existing.UIN
	if uin != nil && *uin > 0 {
		finalUIN = uin
	}
	userJSON, err := marshalNullable(userInfo)
	if err != nil {
		return nil, err
	}
	credJSON, err := marshalNullable(credentials)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	_, err = db.sql.ExecContext(ctx,
		`UPDATE wechat_accounts
		 SET uin=?, alias=?, nickname=?, avatar=?, user_info=?, login_buffer=?, credentials=?, status=?, updated_at=?
		 WHERE id=?`,
		nullableInt(finalUIN), nullableString(finalAlias), nullableString(finalNick), nullableString(finalAvatar),
		userJSON, loginBuffer, credJSON, nullableString(status), now, id,
	)
	if err != nil {
		return nil, err
	}
	return db.GetAccount(ctx, id)
}

func pcmgrAccountIDString(creds map[string]any) string {
	if creds == nil {
		return ""
	}
	pc, ok := creds["pcmgr"].(map[string]any)
	if !ok || pc == nil {
		return ""
	}
	switch v := pc["account_id"].(type) {
	case float64:
		if v > 0 {
			return strconv.FormatInt(int64(v), 10)
		}
	case int64:
		if v > 0 {
			return strconv.FormatInt(v, 10)
		}
	case json.Number:
		return v.String()
	case string:
		return strings.TrimSpace(v)
	}
	return ""
}

func qbbrowserIdentityString(creds map[string]any) string {
	if creds == nil {
		return ""
	}
	qb, ok := creds["qbbrowser"].(map[string]any)
	if !ok || qb == nil {
		return ""
	}
	if oid, ok := qb["openid"].(string); ok && strings.TrimSpace(oid) != "" {
		return strings.TrimSpace(oid)
	}
	if uid, ok := qb["user_id"].(string); ok && strings.TrimSpace(uid) != "" {
		return strings.TrimSpace(uid)
	}
	return ""
}

func extractAccountUnionID(acc *WechatAccount) string {
	if acc == nil {
		return ""
	}
	for _, m := range []map[string]any{acc.UserInfo, acc.Credentials} {
		if m == nil {
			continue
		}
		for _, k := range []string{"unionid", "union_id", "unionId"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	if acc.Credentials != nil {
		for _, subKey := range []string{"pcmgr", "qbbrowser"} {
			if sub, ok := acc.Credentials[subKey].(map[string]any); ok && sub != nil {
				for _, k := range []string{"unionid", "unionId"} {
					if s, ok := sub[k].(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func (db *DB) ListAccounts(ctx context.Context) ([]*WechatAccount, error) {
	rows, err := db.sql.QueryContext(ctx, selectAccountSQL+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WechatAccount
	for rows.Next() {
		acc, err := scanAccountRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, acc)
	}
	return out, rows.Err()
}

func (db *DB) SetAccountUIN(ctx context.Context, id, uin int64) error {
	_, err := db.sql.ExecContext(ctx, "UPDATE wechat_accounts SET uin=?, updated_at=? WHERE id=?", uin, time.Now().Unix(), id)
	return err
}

func (db *DB) SetAccountProfile(ctx context.Context, id int64, nickname, avatar *string, userInfo map[string]any) error {
	userJSON, err := marshalNullable(userInfo)
	if err != nil {
		return err
	}
	_, err = db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET nickname=?, avatar=?, user_info=?, updated_at=? WHERE id=?",
		nullableString(nickname), nullableString(avatar), userJSON, time.Now().Unix(), id,
	)
	return err
}

func (db *DB) SetAccountCredential(ctx context.Context, id int64, loginBuffer string, credentials map[string]any) error {
	credJSON, err := marshalNullable(credentials)
	if err != nil {
		return err
	}
	_, err = db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET login_buffer=?, credentials=?, updated_at=? WHERE id=?",
		loginBuffer, credJSON, time.Now().Unix(), id,
	)
	return err
}

func (db *DB) SetAccountStatus(ctx context.Context, id int64, status string) error {
	now := time.Now().Unix()
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET status=?, last_checked_at=?, updated_at=? WHERE id=?",
		status, now, now, id,
	)
	return err
}

// SetJdRiskURL stores or clears the JD risk verification URL for an account.
// Legacy method without expiry — clears any existing expiry.
func (db *DB) SetJdRiskURL(ctx context.Context, id int64, riskURL string) error {
	now := time.Now().Unix()
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET jd_risk_url=?, jd_risk_expire_at=NULL, updated_at=? WHERE id=?",
		riskURL, now, id,
	)
	return err
}

// SetJdRiskURLWithExpiry stores the JD risk verification URL with a TTL.
// After ttl elapses, the URL should be considered expired and not shown to users.
func (db *DB) SetJdRiskURLWithExpiry(ctx context.Context, id int64, riskURL string, ttl time.Duration) error {
	now := time.Now().Unix()
	expireAt := now + int64(ttl.Seconds())
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET jd_risk_url=?, jd_risk_expire_at=?, updated_at=? WHERE id=?",
		riskURL, expireAt, now, id,
	)
	return err
}

// GetJdRiskURLIfValid returns the stored risk URL if it hasn't expired.
// Returns "" if expired or not set.
func (db *DB) GetJdRiskURLIfValid(ctx context.Context, id int64) (string, error) {
	var riskURL sql.NullString
	var expireAt sql.NullInt64
	err := db.sql.QueryRowContext(ctx,
		"SELECT jd_risk_url, jd_risk_expire_at FROM wechat_accounts WHERE id=?",
		id,
	).Scan(&riskURL, &expireAt)
	if err != nil {
		return "", err
	}
	if !riskURL.Valid || riskURL.String == "" {
		return "", nil
	}
	// If expire_at is set and past, the URL has expired.
	if expireAt.Valid {
		if time.Now().Unix() >= expireAt.Int64 {
			// Auto-clear expired risk URL.
			_ = db.SetJdRiskURL(ctx, id, "")
			return "", nil
		}
	}
	return riskURL.String, nil
}

// SetJdCookie stores the assembled JD cookie string for an account.
func (db *DB) SetJdCookie(ctx context.Context, id int64, ck string) error {
	now := time.Now().Unix()
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET jd_cookie=?, updated_at=? WHERE id=?",
		ck, now, id,
	)
	return err
}

// GetJdCookie retrieves the stored JD cookie for an account.
func (db *DB) GetJdCookie(ctx context.Context, id int64) (string, error) {
	var ck sql.NullString
	err := db.sql.QueryRowContext(ctx,
		"SELECT jd_cookie FROM wechat_accounts WHERE id=?", id,
	).Scan(&ck)
	if err != nil {
		return "", err
	}
	if ck.Valid {
		return ck.String, nil
	}
	return "", nil
}

func (db *DB) DeleteAccount(ctx context.Context, id int64) error {
	return db.deleteAccount(ctx, id, nil)
}

// DeleteAccountIfUnchanged atomically verifies that the account row has not been
// re-scanned or altered since expected was loaded, preventing stale deletions (#205).
func (db *DB) DeleteAccountIfUnchanged(ctx context.Context, expected *WechatAccount) error {
	if expected == nil {
		return ErrAccountAuthorizationChanged
	}
	return db.deleteAccount(ctx, expected.ID, expected)
}

func (db *DB) deleteAccount(ctx context.Context, id int64, expected *WechatAccount) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if expected != nil {
		var ok int
		err = tx.QueryRowContext(ctx,
			`SELECT 1 FROM wechat_accounts
			 WHERE id=? AND openid=? AND created_at=? AND updated_at=? AND login_buffer=? AND status IS ?`,
			id, expected.OpenID, expected.CreatedAt, expected.UpdatedAt, expected.LoginBuffer, nullableString(expected.Status),
		).Scan(&ok)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAccountAuthorizationChanged
		}
		if err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM wechat_accounts WHERE id=?", id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (db *DB) GetSession(ctx context.Context, accountID int64, tcpProxy string) (*SessionRow, error) {
	row := db.sql.QueryRowContext(ctx,
		"SELECT id, wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at FROM sessions WHERE wechat_account_id=? AND tcp_proxy=? AND expires_at>?",
		accountID, tcpProxy, time.Now().Unix(),
	)
	return scanSession(row)
}

// GetSessionAny returns the cached session row regardless of expires_at so the
// protocol pool can renew only the outer MMTLS PSK while keeping a valid AppSession.
func (db *DB) GetSessionAny(ctx context.Context, accountID int64, tcpProxy string) (*SessionRow, error) {
	row := db.sql.QueryRowContext(ctx,
		"SELECT id, wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at FROM sessions WHERE wechat_account_id=? AND tcp_proxy=?",
		accountID, tcpProxy,
	)
	return scanSession(row)
}

func (db *DB) PutSession(ctx context.Context, accountID int64, uin *int64, sessionBlob map[string]any, expiresAt int64, tcpProxy string) error {
	now := time.Now().Unix()
	blob, err := json.Marshal(sessionBlob)
	if err != nil {
		return err
	}
	_, err = db.sql.ExecContext(ctx,
		`INSERT INTO sessions
		(wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(wechat_account_id, tcp_proxy) DO UPDATE SET
		uin=excluded.uin, session_blob=excluded.session_blob,
		expires_at=excluded.expires_at, updated_at=excluded.updated_at`,
		accountID, nullableInt(uin), tcpProxy, string(blob), expiresAt, now, now,
	)
	return err
}

func (db *DB) InvalidateSession(ctx context.Context, accountID int64, tcpProxy string) error {
	_, err := db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE wechat_account_id=? AND tcp_proxy=?", accountID, tcpProxy)
	return err
}

func (db *DB) InvalidateAllSessions(ctx context.Context, accountID int64) error {
	_, err := db.sql.ExecContext(ctx, "DELETE FROM sessions WHERE wechat_account_id=?", accountID)
	return err
}

func (db *DB) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	res, err := db.sql.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<=? AND session_blob NOT LIKE '%"auto_auth"%'`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (db *DB) ListFeatures(ctx context.Context, onlyEnabled bool) ([]Feature, error) {
	sqlText := "SELECT code, name, description, enabled FROM features"
	if onlyEnabled {
		sqlText += " WHERE enabled=1"
	}
	sqlText += " ORDER BY code"
	rows, err := db.sql.QueryContext(ctx, sqlText)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Feature
	for rows.Next() {
		f, err := scanFeature(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (db *DB) ResolveFeature(ctx context.Context, ref any) (*Feature, error) {
	switch v := ref.(type) {
	case float64:
		return db.GetFeature(ctx, int(v))
	case int:
		return db.GetFeature(ctx, v)
	case string:
		if isDigits(v) {
			n, _ := strconv.Atoi(v)
			return db.GetFeature(ctx, n)
		}
		return db.GetFeatureByName(ctx, v)
	default:
		return nil, sql.ErrNoRows
	}
}

func (db *DB) GetFeature(ctx context.Context, code int) (*Feature, error) {
	row := db.sql.QueryRowContext(ctx, "SELECT code, name, description, enabled FROM features WHERE code=?", code)
	f, err := scanFeature(row)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (db *DB) GetFeatureByName(ctx context.Context, name string) (*Feature, error) {
	row := db.sql.QueryRowContext(ctx, "SELECT code, name, description, enabled FROM features WHERE name=? COLLATE NOCASE", name)
	f, err := scanFeature(row)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (a *WechatAccount) ScanChannel() string {
	if a == nil {
		return "appstore"
	}
	if a.Credentials != nil {
		if p, ok := a.Credentials["provider"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "pcmgr":
				return "pcmgr"
			case "gameassist":
				return "gameassist"
			case "qbbrowser":
				return "qbbrowser"
			case "appstore":
				return "appstore"
			}
		}
		if pc, ok := a.Credentials["pcmgr"].(map[string]any); ok && len(pc) > 0 {
			return "pcmgr"
		}
		if qb, ok := a.Credentials["qbbrowser"].(map[string]any); ok && len(qb) > 0 {
			return "qbbrowser"
		}
	}
	lowerOpenID := strings.ToLower(a.OpenID)
	if strings.HasPrefix(lowerOpenID, "pcmgr:") {
		return "pcmgr"
	}
	if strings.HasPrefix(lowerOpenID, "qbbrowser:") {
		return "qbbrowser"
	}
	return "appstore"
}

func (a *WechatAccount) Public() AccountPublic {
	ch := a.ScanChannel()
	var channelOpenID string
	if ch == "qbbrowser" && a.Credentials != nil {
		if qb, ok := a.Credentials["qbbrowser"].(map[string]any); ok && qb != nil {
			if rawOID, ok := qb["openid"].(string); ok {
				rawOID = strings.TrimSpace(rawOID)
				if rawOID != "" && strings.EqualFold(a.OpenID, "qbbrowser:"+rawOID) {
					channelOpenID = rawOID
				}
			}
		}
	}
	return AccountPublic{
		ID:             a.ID,
		OpenID:         a.OpenID,
		ChannelOpenID:  channelOpenID,
		UIN:            a.UIN,
		ScanChannel:    ch,
		Alias:          a.Alias,
		Nickname:       a.Nickname,
		Avatar:         a.Avatar,
		Status:         a.Status,
		JdRiskURL:      a.JdRiskURL,
		JdRiskExpireAt: a.JdRiskExpireAt,
		JdCookie:       a.JdCookie,
		LastCheckedAt:  a.LastCheckedAt,
		CreatedAt:      a.CreatedAt,
		UpdatedAt:      a.UpdatedAt,
	}
}

const selectAccountSQL = `SELECT id, openid, uin, alias, nickname, avatar, user_info, login_buffer, credentials, status, jd_risk_url, jd_risk_expire_at, jd_cookie, last_checked_at, created_at, updated_at FROM wechat_accounts`

type accountScanner interface {
	Scan(dest ...any) error
}

type featureScanner interface {
	Scan(dest ...any) error
}

func (db *DB) scanAccount(row accountScanner) (*WechatAccount, error) {
	return scanAccountRows(row)
}

func scanAccountRows(row accountScanner) (*WechatAccount, error) {
	var (
		a                       WechatAccount
		uin, lastChecked        sql.NullInt64
		alias, nickname, avatar sql.NullString
		userJSON, credJSON      sql.NullString
		status, jdRiskURL       sql.NullString
		jdRiskExpire            sql.NullInt64
		jdCookie                sql.NullString
	)
	err := row.Scan(
		&a.ID, &a.OpenID, &uin, &alias, &nickname, &avatar, &userJSON,
		&a.LoginBuffer, &credJSON, &status, &jdRiskURL, &jdRiskExpire, &jdCookie, &lastChecked, &a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if uin.Valid {
		a.UIN = &uin.Int64
	}
	a.Alias = stringPtrFromNull(alias)
	a.Nickname = stringPtrFromNull(nickname)
	a.Avatar = stringPtrFromNull(avatar)
	a.Status = stringPtrFromNull(status)
	a.JdRiskURL = stringPtrFromNull(jdRiskURL)
	if jdRiskExpire.Valid {
		a.JdRiskExpireAt = &jdRiskExpire.Int64
	}
	a.JdCookie = stringPtrFromNull(jdCookie)
	if lastChecked.Valid {
		a.LastCheckedAt = &lastChecked.Int64
	}
	if userJSON.Valid && userJSON.String != "" {
		_ = json.Unmarshal([]byte(userJSON.String), &a.UserInfo)
	}
	if credJSON.Valid && credJSON.String != "" {
		_ = json.Unmarshal([]byte(credJSON.String), &a.Credentials)
	}
	return &a, nil
}

func scanSession(row accountScanner) (*SessionRow, error) {
	var s SessionRow
	var uin sql.NullInt64
	var blob string
	if err := row.Scan(&s.ID, &s.WechatAccountID, &uin, &s.TCPProxy, &blob, &s.ExpiresAt, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if uin.Valid {
		s.UIN = &uin.Int64
	}
	dec := json.NewDecoder(strings.NewReader(blob))
	dec.UseNumber()
	if err := dec.Decode(&s.SessionBlob); err != nil {
		return nil, fmt.Errorf("decode session_blob: %w", err)
	}
	return &s, nil
}

func scanFeature(row featureScanner) (Feature, error) {
	var f Feature
	var desc sql.NullString
	var enabled int
	if err := row.Scan(&f.Code, &f.Name, &desc, &enabled); err != nil {
		return Feature{}, err
	}
	f.Description = stringPtrFromNull(desc)
	f.Enabled = enabled != 0
	return f, nil
}

func marshalNullable(v map[string]any) (sql.NullString, error) {
	if v == nil {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func nullableString(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *s, Valid: true}
}

func nullableInt(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}

func stringPtrFromNull(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

func stringPtr(s string) *string { return &s }

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

const bindCodeTTLSeconds = 1800 // 30 minutes

// CreateBindCode generates a unique 6-digit numeric bind code for a yyb account.
// If an active (non-expired) unbound code already exists for this account, it reuses it.
func (db *DB) CreateBindCode(ctx context.Context, accountID int64) (string, error) {
	now := time.Now().Unix()
	cutoff := now - bindCodeTTLSeconds
	_, _ = db.sql.ExecContext(ctx,
		"DELETE FROM wx_bindings WHERE wechat_account_id=? AND gzh_openid IS NULL AND created_at < ?",
		accountID, cutoff,
	)
	var existing sql.NullString
	err := db.sql.QueryRowContext(ctx,
		"SELECT bind_code FROM wx_bindings WHERE wechat_account_id=? AND gzh_openid IS NULL AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
		accountID, cutoff,
	).Scan(&existing)
	if err == nil && existing.Valid {
		return existing.String, nil
	}
	for i := 0; i < 10; i++ {
		code := randomBindCode()
		_, err := db.sql.ExecContext(ctx,
			"INSERT INTO wx_bindings(wechat_account_id, bind_code, created_at) VALUES(?,?,?)",
			accountID, code, now,
		)
		if err == nil {
			return code, nil
		}
		// Retry on duplicate (SQLite constraint code 19).
		var sqliteErr interface{ ErrorCode() int }
		if errors.As(err, &sqliteErr) && sqliteErr.ErrorCode() == 19 {
			continue
		}
		return "", err
	}
	return "", fmt.Errorf("failed to generate unique bind code")
}

// BindWxUser binds a gzh openid to a yyb account via an active, non-expired bind code.
func (db *DB) BindWxUser(ctx context.Context, bindCode, gzhOpenID string) (int64, error) {
	now := time.Now().Unix()
	cutoff := now - bindCodeTTLSeconds
	res, err := db.sql.ExecContext(ctx,
		"UPDATE wx_bindings SET gzh_openid=?, bound_at=?, last_gzh_remind_at=0, unsubscribed=0, unsubscribed_at=0 WHERE bind_code=? AND gzh_openid IS NULL AND created_at >= ?",
		gzhOpenID, now, bindCode, cutoff,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, fmt.Errorf("无效、已使用或已过期的绑定码，请在网页端重新生成")
	}
	var accID int64
	err = db.sql.QueryRowContext(ctx,
		"SELECT wechat_account_id FROM wx_bindings WHERE bind_code=?", bindCode,
	).Scan(&accID)
	if err == nil && accID > 0 {
		// Remove stale unbound codes and older superseded bound rows for this account.
		_, _ = db.sql.ExecContext(ctx,
			"DELETE FROM wx_bindings WHERE wechat_account_id=? AND bind_code != ?",
			accID, bindCode,
		)
	}
	return accID, err
}

// GetAccountByGzhOpenID looks up a yyb account by gzh openid.
func (db *DB) GetAccountByGzhOpenID(ctx context.Context, gzhOpenID string) (*WechatAccount, error) {
	row := db.sql.QueryRowContext(ctx,
		selectAccountSQL+` WHERE id=(SELECT wechat_account_id FROM wx_bindings WHERE gzh_openid=? ORDER BY bound_at DESC LIMIT 1)`,
		gzhOpenID,
	)
	return db.scanAccount(row)
}

// GetBindCodeStatus returns the latest bind code for an account and whether it is bound.
// Bound rows take priority over unbound/pending rows.
func (db *DB) GetBindCodeStatus(ctx context.Context, accountID int64) (bindCode string, gzhOpenID *string, err error) {
	var gzh sql.NullString
	err = db.sql.QueryRowContext(ctx,
		"SELECT bind_code, gzh_openid FROM wx_bindings WHERE wechat_account_id=? AND gzh_openid IS NOT NULL AND gzh_openid != '' ORDER BY bound_at DESC LIMIT 1",
		accountID,
	).Scan(&bindCode, &gzh)
	if err == nil && gzh.Valid && strings.TrimSpace(gzh.String) != "" {
		v := gzh.String
		return bindCode, &v, nil
	}
	cutoff := time.Now().Unix() - bindCodeTTLSeconds
	row := db.sql.QueryRowContext(ctx,
		"SELECT bind_code, gzh_openid FROM wx_bindings WHERE wechat_account_id=? AND gzh_openid IS NULL AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
		accountID, cutoff,
	)
	if err := row.Scan(&bindCode, &gzh); err != nil {
		return "", nil, err
	}
	if gzh.Valid && strings.TrimSpace(gzh.String) != "" {
		v := gzh.String
		gzhOpenID = &v
	}
	return bindCode, gzhOpenID, nil
}

// GetPendingBindCode returns an active (non-expired) unbound bind code for an account, if any.
func (db *DB) GetPendingBindCode(ctx context.Context, accountID int64) (string, error) {
	cutoff := time.Now().Unix() - bindCodeTTLSeconds
	var code string
	err := db.sql.QueryRowContext(ctx,
		"SELECT bind_code FROM wx_bindings WHERE wechat_account_id=? AND gzh_openid IS NULL AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
		accountID, cutoff,
	).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return code, err
}

func computeGzhBindingInfo(gzhOpenID string, boundAt, remindedAt int64, unsubscribed bool, unsubscribedAt, ttlSeconds, now int64) GzhBindingInfo {
	gzhOpenID = strings.TrimSpace(gzhOpenID)
	if gzhOpenID == "" {
		return GzhBindingInfo{}
	}
	info := GzhBindingInfo{
		EverBound:      true,
		GzhOpenID:      gzhOpenID,
		BoundAt:        boundAt,
		RemindedAt:     remindedAt,
		Unsubscribed:   unsubscribed,
		UnsubscribedAt: unsubscribedAt,
	}
	if unsubscribed {
		info.Active = false
		return info
	}
	if ttlSeconds <= 0 {
		info.Active = true
		return info
	}
	info.ExpireAt = boundAt + ttlSeconds
	if boundAt > 0 && info.ExpireAt > now {
		info.Active = true
	} else {
		info.Expired = true
	}
	return info
}

// gzhOpenIDVariants builds exact candidate gzh_openid keys for a raw WeChat MP OpenID
// (or an IM-prefixed gid like "wxmp_oXXX"), avoiding unsafe SQL LIKE wildcards.
func gzhOpenIDVariants(rawOrPrefixed string) []string {
	s := strings.TrimSpace(rawOrPrefixed)
	if s == "" {
		return nil
	}
	raw := s
	for _, pfx := range []string{"wxmp_", "wechatmp_", "wxpublic_", "gzh_", "wx_"} {
		if len(s) > len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			raw = s[len(pfx):]
			break
		}
	}
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(s)
	add(raw)
	for _, pfx := range []string{"wxmp_", "wechatmp_", "wxpublic_", "gzh_", "wx_"} {
		add(pfx + raw)
	}
	return out
}

// GetGzhBindingInfo returns detailed official account binding status with unsubscribe & TTL evaluation.
func (db *DB) GetGzhBindingInfo(ctx context.Context, accountID int64, ttlSeconds int64) (GzhBindingInfo, error) {
	var gzh sql.NullString
	var bAt, rAt, unsub, unsubAt sql.NullInt64
	err := db.sql.QueryRowContext(ctx,
		`SELECT gzh_openid, bound_at, COALESCE(last_gzh_remind_at, 0), COALESCE(unsubscribed, 0), COALESCE(unsubscribed_at, 0)
		 FROM wx_bindings
		 WHERE wechat_account_id=? AND gzh_openid IS NOT NULL AND gzh_openid != ''
		 ORDER BY bound_at DESC LIMIT 1`,
		accountID,
	).Scan(&gzh, &bAt, &rAt, &unsub, &unsubAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GzhBindingInfo{}, nil
	}
	if err != nil {
		return GzhBindingInfo{}, err
	}
	return computeGzhBindingInfo(gzh.String, bAt.Int64, rAt.Int64, unsub.Int64 != 0, unsubAt.Int64, ttlSeconds, time.Now().Unix()), nil
}

// RenewWxByGzhOpenID extends bound_at to now (and clears unsubscribed) for all accounts bound to gzhOpenID.
func (db *DB) RenewWxByGzhOpenID(ctx context.Context, gzhOpenID string) (renewedAccounts int64, enabledScripts int, newBoundAt int64, err error) {
	variants := gzhOpenIDVariants(gzhOpenID)
	if len(variants) == 0 {
		return 0, 0, 0, nil
	}
	placeholders := strings.Repeat("?,", len(variants))
	placeholders = placeholders[:len(placeholders)-1]
	now := time.Now().Unix()
	args := make([]any, 0, len(variants)+1)
	args = append(args, now)
	for _, v := range variants {
		args = append(args, v)
	}
	res, err := db.sql.ExecContext(ctx,
		"UPDATE wx_bindings SET bound_at=?, last_gzh_remind_at=0, unsubscribed=0, unsubscribed_at=0 WHERE gzh_openid IN ("+placeholders+")",
		args...,
	)
	if err != nil {
		return 0, 0, 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, 0, 0, nil
	}
	qArgs := make([]any, len(variants))
	for i, v := range variants {
		qArgs[i] = v
	}
	_ = db.sql.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_script_prefs
		 WHERE enabled=1 AND wechat_account_id IN (
		     SELECT DISTINCT wechat_account_id FROM wx_bindings WHERE gzh_openid IN (`+placeholders+`)
		 )`,
		qArgs...,
	).Scan(&enabledScripts)
	return n, enabledScripts, now, nil
}

// MarkGzhUnsubscribedByRawOpenID immediately marks matching bindings as unsubscribed when WeChat pushes
// Event=unsubscribe through the transparent proxy, preserving script prefs so re-subscribing restores them.
func (db *DB) MarkGzhUnsubscribedByRawOpenID(ctx context.Context, rawOpenID string) ([]WechatAccount, error) {
	variants := gzhOpenIDVariants(rawOpenID)
	if len(variants) == 0 {
		return nil, nil
	}
	placeholders := strings.Repeat("?,", len(variants))
	placeholders = placeholders[:len(placeholders)-1]

	qArgs := make([]any, len(variants))
	for i, v := range variants {
		qArgs[i] = v
	}
	rows, err := db.sql.QueryContext(ctx,
		selectAccountSQL+`
		WHERE id IN (
			SELECT DISTINCT wechat_account_id FROM wx_bindings
			WHERE gzh_openid IN (`+placeholders+`) AND COALESCE(unsubscribed, 0) = 0
		)`,
		qArgs...,
	)
	if err != nil {
		return nil, err
	}
	var affected []WechatAccount
	for rows.Next() {
		acc, err := db.scanAccount(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		affected = append(affected, *acc)
	}
	rows.Close()
	if len(affected) == 0 {
		return nil, nil
	}

	now := time.Now().Unix()
	uArgs := make([]any, 0, len(variants)+1)
	uArgs = append(uArgs, now)
	for _, v := range variants {
		uArgs = append(uArgs, v)
	}
	if _, err := db.sql.ExecContext(ctx,
		"UPDATE wx_bindings SET unsubscribed=1, unsubscribed_at=? WHERE gzh_openid IN ("+placeholders+")",
		uArgs...,
	); err != nil {
		return nil, err
	}
	return affected, nil
}

// RestoreGzhSubscribedByRawOpenID automatically restores previously unsubscribed bindings when WeChat pushes
// Event=subscribe for the same OpenID, seamlessly resuming their preserved MiniProgram scripts.
func (db *DB) RestoreGzhSubscribedByRawOpenID(ctx context.Context, rawOpenID string) ([]WechatAccount, error) {
	variants := gzhOpenIDVariants(rawOpenID)
	if len(variants) == 0 {
		return nil, nil
	}
	placeholders := strings.Repeat("?,", len(variants))
	placeholders = placeholders[:len(placeholders)-1]

	qArgs := make([]any, len(variants))
	for i, v := range variants {
		qArgs[i] = v
	}
	rows, err := db.sql.QueryContext(ctx,
		selectAccountSQL+`
		WHERE id IN (
			SELECT DISTINCT wechat_account_id FROM wx_bindings
			WHERE gzh_openid IN (`+placeholders+`) AND COALESCE(unsubscribed, 0) = 1
		)`,
		qArgs...,
	)
	if err != nil {
		return nil, err
	}
	var restored []WechatAccount
	for rows.Next() {
		acc, err := db.scanAccount(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		restored = append(restored, *acc)
	}
	rows.Close()
	if len(restored) == 0 {
		return nil, nil
	}

	now := time.Now().Unix()
	uArgs := make([]any, 0, len(variants)+1)
	uArgs = append(uArgs, now)
	for _, v := range variants {
		uArgs = append(uArgs, v)
	}
	if _, err := db.sql.ExecContext(ctx,
		"UPDATE wx_bindings SET unsubscribed=0, unsubscribed_at=0, bound_at=?, last_gzh_remind_at=0 WHERE gzh_openid IN ("+placeholders+")",
		uArgs...,
	); err != nil {
		return nil, err
	}
	return restored, nil
}

// UnbindWxByGzhOpenID permanently removes all official account bindings matching gzhOpenID (explicit unbind).
func (db *DB) UnbindWxByGzhOpenID(ctx context.Context, gzhOpenID string) (int64, error) {
	variants := gzhOpenIDVariants(gzhOpenID)
	if len(variants) == 0 {
		return 0, nil
	}
	placeholders := strings.Repeat("?,", len(variants))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(variants))
	for i, v := range variants {
		args[i] = v
	}
	res, err := db.sql.ExecContext(ctx, "DELETE FROM wx_bindings WHERE gzh_openid IN ("+placeholders+")", args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// UnbindWxByAccount revokes the official account binding for a specific YYB account.
func (db *DB) UnbindWxByAccount(ctx context.Context, accountID int64) error {
	_, err := db.sql.ExecContext(ctx, "DELETE FROM wx_bindings WHERE wechat_account_id=?", accountID)
	return err
}

// ListGzhBindingSummaryMap returns unsubscribe- and TTL-aware binding status for every account that has ever bound GZH.
func (db *DB) ListGzhBindingSummaryMap(ctx context.Context, ttlSeconds int64) (map[int64]GzhBindingInfo, error) {
	rows, err := db.sql.QueryContext(ctx,
		`SELECT wechat_account_id, gzh_openid, MAX(COALESCE(bound_at, 0)), MAX(COALESCE(last_gzh_remind_at, 0)),
		        MAX(COALESCE(unsubscribed, 0)), MAX(COALESCE(unsubscribed_at, 0))
		 FROM wx_bindings
		 WHERE gzh_openid IS NOT NULL AND gzh_openid != ''
		 GROUP BY wechat_account_id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	out := map[int64]GzhBindingInfo{}
	for rows.Next() {
		var id int64
		var gzh string
		var bAt, rAt, unsub, unsubAt int64
		if err := rows.Scan(&id, &gzh, &bAt, &rAt, &unsub, &unsubAt); err != nil {
			return nil, err
		}
		out[id] = computeGzhBindingInfo(gzh, bAt, rAt, unsub != 0, unsubAt, ttlSeconds, now)
	}
	return out, rows.Err()
}

// ListExpiringGzhBindings returns active bound accounts (with >= 1 enabled script) whose GZH verification
// will expire within warnWindowSeconds (or expired within the past 24h) and have not been reminded in this cycle.
func (db *DB) ListExpiringGzhBindings(ctx context.Context, ttlSeconds, warnWindowSeconds int64) ([]ExpiringGzhAccount, error) {
	if ttlSeconds <= 0 {
		return nil, nil
	}
	now := time.Now().Unix()
	rows, err := db.sql.QueryContext(ctx,
		`SELECT wb.wechat_account_id, wb.gzh_openid, MAX(COALESCE(wb.bound_at, 0)) AS b_at, MAX(COALESCE(wb.last_gzh_remind_at, 0)) AS r_at
		 FROM wx_bindings wb
		 WHERE wb.gzh_openid IS NOT NULL AND wb.gzh_openid != ''
		   AND COALESCE(wb.unsubscribed, 0) = 0
		   AND EXISTS (SELECT 1 FROM user_script_prefs p WHERE p.wechat_account_id = wb.wechat_account_id AND p.enabled = 1)
		 GROUP BY wb.wechat_account_id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type candidate struct {
		accID int64
		info  GzhBindingInfo
	}
	var cands []candidate
	for rows.Next() {
		var accID int64
		var gzh string
		var bAt, rAt int64
		if err := rows.Scan(&accID, &gzh, &bAt, &rAt); err != nil {
			return nil, err
		}
		info := computeGzhBindingInfo(gzh, bAt, rAt, false, 0, ttlSeconds, now)
		if !info.EverBound || info.BoundAt <= 0 {
			continue
		}
		if info.RemindedAt >= info.BoundAt {
			continue
		}
		if info.ExpireAt <= now+warnWindowSeconds && info.ExpireAt >= now-86400 {
			cands = append(cands, candidate{accID: accID, info: info})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []ExpiringGzhAccount
	for _, c := range cands {
		acc, err := db.GetAccount(ctx, c.accID)
		if err != nil || acc == nil {
			continue
		}
		if acc.Status != nil && *acc.Status == "expired" {
			continue
		}
		out = append(out, ExpiringGzhAccount{Account: *acc, Binding: c.info})
	}
	return out, nil
}

func (db *DB) MarkGzhBindingReminded(ctx context.Context, accountID int64, ts int64) error {
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wx_bindings SET last_gzh_remind_at=? WHERE wechat_account_id=? AND gzh_openid IS NOT NULL AND gzh_openid != ''",
		ts, accountID,
	)
	return err
}

// PushWxMessage adds a message to the wx_messages pool.
func (db *DB) PushWxMessage(ctx context.Context, accountID int64, msgType, content string) (*WxMessage, error) {
	res, err := db.sql.ExecContext(ctx,
		"INSERT INTO wx_messages(wechat_account_id, msg_type, content, is_read, created_at) VALUES(?,?,?,0,?)",
		accountID, msgType, content, time.Now().Unix(),
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &WxMessage{
		ID:              id,
		WechatAccountID: accountID,
		MsgType:         msgType,
		Content:         content,
		CreatedAt:       time.Now().Unix(),
	}, nil
}

// FetchPendingMessages returns all unread messages for an account.
func (db *DB) FetchPendingMessages(ctx context.Context, accountID int64) ([]WxMessage, error) {
	rows, err := db.sql.QueryContext(ctx,
		"SELECT id, wechat_account_id, msg_type, content, is_read, created_at FROM wx_messages WHERE wechat_account_id=? AND is_read=0 ORDER BY id ASC",
		accountID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WxMessage
	for rows.Next() {
		var m WxMessage
		var isRead int64
		if err := rows.Scan(&m.ID, &m.WechatAccountID, &m.MsgType, &m.Content, &isRead, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.IsRead = isRead != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

// MarkMessagesRead marks all unread messages for an account as read.
func (db *DB) MarkMessagesRead(ctx context.Context, accountID int64) error {
	_, err := db.sql.ExecContext(ctx,
		"UPDATE wx_messages SET is_read=1 WHERE wechat_account_id=? AND is_read=0",
		accountID,
	)
	return err
}

func randomBindCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return fmt.Sprintf("%06d", time.Now().UnixNano()%900000+100000)
	}
	return fmt.Sprintf("%06d", n.Int64()+100000)
}

// MaskWxPusherUID masks a WxPusher UID (e.g. "UID_abcdef123456" -> "UID_abcd****3456") for safe UI display.
func MaskWxPusherUID(uid string) string {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return ""
	}
	if len(uid) <= 10 {
		return uid[:min(4, len(uid))] + "****"
	}
	return uid[:8] + "****" + uid[len(uid)-4:]
}

// UpsertWxPusherBinding binds or updates the WxPusher UID for a YYB account.
func (db *DB) UpsertWxPusherBinding(ctx context.Context, accountID int64, uid, source string) (*WxPusherBinding, error) {
	uid = strings.TrimSpace(uid)
	if accountID <= 0 || uid == "" {
		return nil, fmt.Errorf("account_id and wxpusher_uid are required")
	}
	now := time.Now().Unix()
	_, err := db.sql.ExecContext(ctx,
		`INSERT INTO wxpusher_bindings(wechat_account_id, wxpusher_uid, source, bound_at, updated_at, last_risk_push_at, last_scan_push_at)
		 VALUES(?, ?, ?, ?, ?, 0, 0)
		 ON CONFLICT(wechat_account_id) DO UPDATE SET
		 wxpusher_uid=excluded.wxpusher_uid,
		 source=excluded.source,
		 bound_at=CASE WHEN wxpusher_bindings.wxpusher_uid != excluded.wxpusher_uid THEN excluded.bound_at ELSE wxpusher_bindings.bound_at END,
		 updated_at=excluded.updated_at`,
		accountID, uid, strings.TrimSpace(source), now, now,
	)
	if err != nil {
		return nil, err
	}
	return db.GetWxPusherBinding(ctx, accountID)
}

// GetWxPusherBinding retrieves the WxPusher binding for an account, or sql.ErrNoRows if unbound.
func (db *DB) GetWxPusherBinding(ctx context.Context, accountID int64) (*WxPusherBinding, error) {
	var b WxPusherBinding
	err := db.sql.QueryRowContext(ctx,
		`SELECT wechat_account_id, wxpusher_uid, source, bound_at, updated_at, last_risk_push_at, last_scan_push_at
		 FROM wxpusher_bindings WHERE wechat_account_id=?`,
		accountID,
	).Scan(&b.WechatAccountID, &b.WxPusherUID, &b.Source, &b.BoundAt, &b.UpdatedAt, &b.LastRiskPushAt, &b.LastScanPushAt)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// DeleteWxPusherBinding removes the WxPusher binding for an account.
func (db *DB) DeleteWxPusherBinding(ctx context.Context, accountID int64) error {
	_, err := db.sql.ExecContext(ctx, "DELETE FROM wxpusher_bindings WHERE wechat_account_id=?", accountID)
	return err
}

// ListWxPusherBindingsMap returns all active WxPusher bindings indexed by wechat_account_id.
func (db *DB) ListWxPusherBindingsMap(ctx context.Context) (map[int64]*WxPusherBinding, error) {
	rows, err := db.sql.QueryContext(ctx,
		`SELECT wechat_account_id, wxpusher_uid, source, bound_at, updated_at, last_risk_push_at, last_scan_push_at
		 FROM wxpusher_bindings`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]*WxPusherBinding)
	for rows.Next() {
		var b WxPusherBinding
		if err := rows.Scan(&b.WechatAccountID, &b.WxPusherUID, &b.Source, &b.BoundAt, &b.UpdatedAt, &b.LastRiskPushAt, &b.LastScanPushAt); err != nil {
			return nil, err
		}
		bCopy := b
		out[b.WechatAccountID] = &bCopy
	}
	return out, rows.Err()
}

// MarkWxPusherNotified updates or resets per-event push cooldown timestamps.
func (db *DB) MarkWxPusherNotified(ctx context.Context, accountID int64, kind string, ts int64) error {
	var query string
	switch kind {
	case "risk":
		query = "UPDATE wxpusher_bindings SET last_risk_push_at=?, updated_at=? WHERE wechat_account_id=?"
	case "rescan":
		query = "UPDATE wxpusher_bindings SET last_scan_push_at=?, updated_at=? WHERE wechat_account_id=?"
	case "clear_risk":
		ts = 0
		query = "UPDATE wxpusher_bindings SET last_risk_push_at=?, updated_at=? WHERE wechat_account_id=?"
	case "clear_rescan":
		ts = 0
		query = "UPDATE wxpusher_bindings SET last_scan_push_at=?, updated_at=? WHERE wechat_account_id=?"
	default:
		return fmt.Errorf("unknown notify kind: %s", kind)
	}
	_, err := db.sql.ExecContext(ctx, query, ts, time.Now().Unix(), accountID)
	return err
}

// ── User Script Preferences & Scheduled Execution Logs ────────────────────────

func (db *DB) GetUserScriptPrefs(ctx context.Context, accountID int64) (map[string]bool, error) {
	rows, err := db.sql.QueryContext(ctx,
		"SELECT script_key, enabled FROM user_script_prefs WHERE wechat_account_id=?",
		accountID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var key string
		var enabled int64
		if err := rows.Scan(&key, &enabled); err != nil {
			return nil, err
		}
		out[key] = enabled != 0
	}
	return out, rows.Err()
}

func (db *DB) SetUserScriptPrefs(ctx context.Context, accountID int64, prefs map[string]bool) error {
	_, err := db.SetUserScriptPrefsWithStats(ctx, accountID, prefs)
	return err
}

// SetUserScriptPrefsWithStats updates a user's script selections and atomically clears
// historical run logs (including unpushed digest entries) for any script set to disabled.
func (db *DB) SetUserScriptPrefsWithStats(ctx context.Context, accountID int64, prefs map[string]bool) (int64, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var clearedLogs int64
	for key, enabled := range prefs {
		v := int64(0)
		if enabled {
			v = 1
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_script_prefs(wechat_account_id, script_key, enabled, updated_at)
			 VALUES(?, ?, ?, ?)
			 ON CONFLICT(wechat_account_id, script_key) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at`,
			accountID, key, v, now,
		); err != nil {
			return 0, err
		}
		if !enabled {
			res, err := tx.ExecContext(ctx,
				`DELETE FROM script_run_logs WHERE wechat_account_id=? AND script_key=?`,
				accountID, key,
			)
			if err != nil {
				return 0, err
			}
			if n, err := res.RowsAffected(); err == nil {
				clearedLogs += n
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return clearedLogs, nil
}

// ListEligibleAccountsForScript returns accounts that have enabled scriptKey,
// have an active (non-expired) official account ("3DS电影") binding, and are not YYB-expired.
func (db *DB) ListEligibleAccountsForScript(ctx context.Context, scriptKey string, ttlSeconds int64) ([]WechatAccount, error) {
	minBoundAt := int64(0)
	if ttlSeconds > 0 {
		minBoundAt = time.Now().Unix() - ttlSeconds
	}
	rows, err := db.sql.QueryContext(ctx,
		selectAccountSQL+`
		WHERE id IN (
			SELECT p.wechat_account_id
			FROM user_script_prefs p
			INNER JOIN wx_bindings wb ON wb.wechat_account_id = p.wechat_account_id
			WHERE p.script_key = ?
			  AND p.enabled = 1
			  AND wb.gzh_openid IS NOT NULL
			  AND wb.gzh_openid != ''
			  AND COALESCE(wb.unsubscribed, 0) = 0
			  AND (? <= 0 OR COALESCE(wb.bound_at, 0) > ?)
		)
		AND COALESCE(status, '') != 'expired'
		ORDER BY id ASC`,
		scriptKey, ttlSeconds, minBoundAt,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WechatAccount
	for rows.Next() {
		acc, err := db.scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *acc)
	}
	return out, rows.Err()
}

func (db *DB) ListEnabledScriptCountsByAccount(ctx context.Context) (map[int64]int, error) {
	rows, err := db.sql.QueryContext(ctx,
		"SELECT wechat_account_id, COUNT(*) FROM user_script_prefs WHERE enabled=1 GROUP BY wechat_account_id",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var cnt int
		if err := rows.Scan(&id, &cnt); err != nil {
			return nil, err
		}
		out[id] = cnt
	}
	return out, rows.Err()
}

func (db *DB) ListEnabledAccountCountsByScript(ctx context.Context, ttlSeconds int64) (map[string]int, error) {
	minBoundAt := int64(0)
	if ttlSeconds > 0 {
		minBoundAt = time.Now().Unix() - ttlSeconds
	}
	rows, err := db.sql.QueryContext(ctx,
		`SELECT p.script_key, COUNT(DISTINCT p.wechat_account_id)
		 FROM user_script_prefs p
		 INNER JOIN wx_bindings wb ON wb.wechat_account_id = p.wechat_account_id
		 WHERE p.enabled = 1
		   AND wb.gzh_openid IS NOT NULL
		   AND wb.gzh_openid != ''
		   AND COALESCE(wb.unsubscribed, 0) = 0
		   AND (? <= 0 OR COALESCE(wb.bound_at, 0) > ?)
		 GROUP BY p.script_key`,
		ttlSeconds, minBoundAt,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var cnt int
		if err := rows.Scan(&key, &cnt); err != nil {
			return nil, err
		}
		out[key] = cnt
	}
	return out, rows.Err()
}

func (db *DB) RecordScriptRunLog(ctx context.Context, entry ScriptRunLog) error {
	pushed := int64(0)
	if entry.DigestPushed {
		pushed = 1
	}
	_, err := db.sql.ExecContext(ctx,
		`INSERT INTO script_run_logs(wechat_account_id, script_key, status, summary, detail, duration_ms, started_at, finished_at, digest_pushed)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.WechatAccountID, entry.ScriptKey, entry.Status, entry.Summary, entry.Detail,
		entry.DurationMS, entry.StartedAt, entry.FinishedAt, pushed,
	)
	if err != nil {
		return err
	}
	// Keep at most 10 historical logs per (account, script) to prevent unbounded DB growth.
	_, _ = db.sql.ExecContext(ctx,
		`DELETE FROM script_run_logs
		 WHERE wechat_account_id=? AND script_key=?
		   AND id NOT IN (
		       SELECT id FROM script_run_logs
		       WHERE wechat_account_id=? AND script_key=?
		       ORDER BY id DESC LIMIT 10
		   )`,
		entry.WechatAccountID, entry.ScriptKey, entry.WechatAccountID, entry.ScriptKey,
	)
	return nil
}

func (db *DB) GetLatestScriptRunsForAccount(ctx context.Context, accountID int64) (map[string]ScriptRunLog, error) {
	rows, err := db.sql.QueryContext(ctx,
		`SELECT l.id, l.wechat_account_id, l.script_key, l.status, l.summary, l.detail, l.duration_ms, l.started_at, l.finished_at, l.digest_pushed
		 FROM script_run_logs l
		 INNER JOIN (
		     SELECT script_key, MAX(id) AS max_id
		     FROM script_run_logs
		     WHERE wechat_account_id=?
		     GROUP BY script_key
		 ) latest ON latest.max_id = l.id`,
		accountID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ScriptRunLog{}
	for rows.Next() {
		var r ScriptRunLog
		var pushed int64
		if err := rows.Scan(&r.ID, &r.WechatAccountID, &r.ScriptKey, &r.Status, &r.Summary, &r.Detail, &r.DurationMS, &r.StartedAt, &r.FinishedAt, &pushed); err != nil {
			return nil, err
		}
		r.DigestPushed = pushed != 0
		out[r.ScriptKey] = r
	}
	return out, rows.Err()
}

func (db *DB) ListUnpushedScriptRunLogs(ctx context.Context) ([]ScriptRunLog, error) {
	rows, err := db.sql.QueryContext(ctx,
		`SELECT id, wechat_account_id, script_key, status, summary, detail, duration_ms, started_at, finished_at, digest_pushed
		 FROM script_run_logs
		 WHERE digest_pushed = 0
		 ORDER BY wechat_account_id ASC, finished_at ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScriptRunLog
	for rows.Next() {
		var r ScriptRunLog
		var pushed int64
		if err := rows.Scan(&r.ID, &r.WechatAccountID, &r.ScriptKey, &r.Status, &r.Summary, &r.Detail, &r.DurationMS, &r.StartedAt, &r.FinishedAt, &pushed); err != nil {
			return nil, err
		}
		r.DigestPushed = pushed != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (db *DB) MarkScriptRunLogsPushed(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "UPDATE script_run_logs SET digest_pushed=1 WHERE id=?", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) GetGlobalDisabledScripts(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	var raw string
	err := db.sql.QueryRowContext(ctx, "SELECT value FROM app_settings WHERE key='disabled_scripts'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out, nil
}

func (db *DB) SetGlobalDisabledScripts(ctx context.Context, disabled map[string]bool) error {
	clean := map[string]bool{}
	for k, v := range disabled {
		if v && strings.TrimSpace(k) != "" {
			clean[strings.TrimSpace(k)] = true
		}
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = db.sql.ExecContext(ctx,
		`INSERT INTO app_settings(key, value, updated_at) VALUES('disabled_scripts', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		string(raw), now,
	)
	return err
}

// SiteNotice represents the admin-configurable temporary announcement banner
// displayed on the QR scan homepage (/) and user center (/my).
type SiteNotice struct {
	Enabled   bool   `json:"enabled"`
	Level     string `json:"level"`
	Title     string `json:"title"`
	Content   string `json:"content"`
	UpdatedAt int64  `json:"updated_at"`
}

func (n SiteNotice) IsActive() bool {
	return n.Enabled && strings.TrimSpace(n.Content) != ""
}

func NormalizeSiteNotice(n SiteNotice) SiteNotice {
	switch strings.ToLower(strings.TrimSpace(n.Level)) {
	case "info", "warn", "danger", "success":
		n.Level = strings.ToLower(strings.TrimSpace(n.Level))
	default:
		n.Level = "warn"
	}
	n.Title = strings.TrimSpace(n.Title)
	if r := []rune(n.Title); len(r) > 40 {
		n.Title = string(r[:40])
	}
	n.Content = strings.TrimSpace(strings.ReplaceAll(n.Content, "\r\n", "\n"))
	if r := []rune(n.Content); len(r) > 600 {
		n.Content = string(r[:600])
	}
	return n
}

func (db *DB) GetSiteNotice(ctx context.Context) (SiteNotice, error) {
	out := SiteNotice{Level: "warn"}
	var raw string
	var updatedAt int64
	err := db.sql.QueryRowContext(ctx, "SELECT value, updated_at FROM app_settings WHERE key='site_notice'").Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	_ = json.Unmarshal([]byte(raw), &out)
	out = NormalizeSiteNotice(out)
	if out.UpdatedAt == 0 {
		out.UpdatedAt = updatedAt
	}
	return out, nil
}

func (db *DB) SetSiteNotice(ctx context.Context, n SiteNotice) (SiteNotice, error) {
	clean := NormalizeSiteNotice(n)
	now := time.Now().Unix()
	clean.UpdatedAt = now
	raw, err := json.Marshal(clean)
	if err != nil {
		return clean, err
	}
	_, err = db.sql.ExecContext(ctx,
		`INSERT INTO app_settings(key, value, updated_at) VALUES('site_notice', ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		string(raw), now,
	)
	return clean, err
}
