package qr

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/protocol"
)

// 应用宝（appstore）渠道设备登记。
//
// 腾讯自 2026-12-11 起在 pcyyb_oauth 回调上校验 guid 是否为“已登记”的设备；
// 自 2026-12-14/15 起（YYB-Go-Enhanced issue #202）进一步要求：以该 guid 注册的
// wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe 连接在回调期间必须仍在线，
// 连接断开后约 50ms 内回调即恢复 HTTP 403。
//
// 官方 PC 客户端在扫码登录前连接该地址并发送
//
//	{"guid": "<32位hex>", "type": 1, "qimei36": "<36位hex>"}
//
// 网关返回 {"Ret":0,"Msg":"ok"} 表示设备登记完成。仅有登记帧还不够：
// 2026-12-15 起网关还要求连接紧接着发送带 {"guid":..., "type":2} 载荷的
// WebSocket Ping 心跳和一帧 type=5 设备属性上报，并以 Pong 应答确认在线
// （YYB-Go-Enhanced v0.3.23 的订阅通道即如此实现）。只发登记帧、或只发空载荷
// Ping 的连接在网关侧不算"在线设备"，pcyyb_oauth 回调仍返回 403。
// qimei36 也必须是真实设备指纹（固定值，可用 YYB_APPSTORE_QIMEI36 覆盖），
// 随机生成的 36 位 hex 过不了 2026-12-14 后的校验；guid 则每账号独立生成。
//
// 因此本文件维护一条与扫码会话同生命周期的长连接（appstoreDeviceLink）：
// 创建二维码前完成登记 + 心跳 + 属性上报并等到 Pong 才放行，周期保活重复
// 心跳帧，pcyyb_oauth 回调前再做一次带 Pong 验证的在线确认（失败则同
// guid 重连重登记），会话结束（确认成功 / 过期 / 取消 / 清理）时关闭。

const (
	appstoreSubscribeURL       = "wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe"
	appstoreRegisterTimeout    = 15 * time.Second
	appstoreLinkPingInterval   = 30 * time.Second
	appstoreLinkReadTimeout    = 90 * time.Second
	websocketGUID              = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	appstoreSubscribeFrameType = 1
	appstoreHeartbeatFrameType = 2
	appstoreAttributeFrameType = 5

	// defaultAppstoreQimei36 为应用宝渠道统一使用的真实设备 qimei36。
	// 随机生成的 qimei36 已被网关拒绝（回调 403）；如需更换，设置环境变量
	// YYB_APPSTORE_QIMEI36 为另一个真实的 36 位 hex 设备指纹。
	defaultAppstoreQimei36 = "40c13e04ccc4ffd286e095a9300015718618"
)

// WebSocket 帧类型（RFC 6455）。
const (
	wsOpcodeText   = 0x1
	wsOpcodeBinary = 0x2
	wsOpcodeClose  = 0x8
	wsOpcodePing   = 0x9
	wsOpcodePong   = 0xA
)

var (
	hex32RE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex36RE = regexp.MustCompile(`^[0-9a-f]{36}$`)

	errAppstoreLinkClosed = errors.New("应用宝设备 subscribe 连接已关闭")
)

type appstoreDevice struct {
	GUID    string
	Qimei36 string
	// Link 为该设备在 subscribe 网关上的在线长连接；离线模式下为 nil。
	Link *appstoreDeviceLink
}

type appstoreDialOptions struct {
	ProxyValue     string
	FallbackDirect bool
	Timeout        time.Duration
}

var (
	appstoreSubscribeURLVar    = appstoreSubscribeURL
	appstoreSubscribeTLSConfig *tls.Config
	// openAppstoreLinkFn 可在测试中替换，避免真实访问腾讯网关。
	openAppstoreLinkFn = openAppstoreLinkConn
)

func normalizeAppstoreGUID(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	if s == "" {
		return "", fmt.Errorf("设备 guid 为空")
	}
	if len(s) != 32 {
		return "", fmt.Errorf("设备 guid 长度应为 32 位十六进制，实为 %d 位", len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("设备 guid 不是十六进制")
	}
	return s, nil
}

func normalizeAppstoreQimei36(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !hex36RE.MatchString(s) {
		return ""
	}
	return s
}

// newAppstoreGUID 生成 UUIDv4 形式的 32 位十六进制设备 guid，与官方客户端一致。
func newAppstoreGUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[:]), nil
}

// appstoreQimei36 返回应用宝渠道统一使用的设备 qimei36：优先取环境变量
// YYB_APPSTORE_QIMEI36（须为 36 位 hex），否则用内置真实设备指纹。
// 登记帧、type=5 属性帧与回调 Cookie 必须使用同一个值。
func appstoreQimei36() string {
	if v := normalizeAppstoreQimei36(os.Getenv("YYB_APPSTORE_QIMEI36")); v != "" {
		return v
	}
	return defaultAppstoreQimei36
}

// shortGUID 输出 guid 前缀用于诊断日志，避免完整设备标识落入日志。
func shortGUID(guid string) string {
	if len(guid) > 8 {
		return guid[:8] + "…"
	}
	return guid
}

// resolveAppstoreDevice 为当前会话分配或复用已登记的设备 guid，并保证：
//   - Qimei36 始终非空，且登记帧与回调 Cookie 使用同一值；
//   - 返回的 Link 已完成 subscribe 登记并保持在线（离线模式除外）；
//   - boundGUID 非空时复用账号既有设备标识，调用方负责在会话结束时 Close。
func resolveAppstoreDevice(ctx context.Context, boundGUID, boundQimei string, opts appstoreDialOptions, ensureRegistered, offline bool) (appstoreDevice, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	guid := ""
	if strings.TrimSpace(boundGUID) != "" {
		g, err := normalizeAppstoreGUID(boundGUID)
		if err != nil {
			return appstoreDevice{}, err
		}
		guid = g
	} else {
		g, err := newAppstoreGUID()
		if err != nil {
			return appstoreDevice{}, fmt.Errorf("生成设备 guid 失败: %w", err)
		}
		guid = g
	}
	// qimei36 不再随机生成、也不复用账号库里存的旧随机值：统一使用真实
	// 设备指纹（见 appstoreQimei36）。boundQimei 仅保留参数兼容，不再生效；
	// 重扫成功后新值会随凭据落库，覆盖旧的随机值。
	_ = boundQimei
	qimei36 := appstoreQimei36()
	if offline {
		return appstoreDevice{GUID: guid, Qimei36: qimei36}, nil
	}
	if !ensureRegistered {
		return appstoreDevice{GUID: guid, Qimei36: qimei36}, nil
	}
	link, err := openAppstoreLinkWithRetry(ctx, guid, qimei36, opts)
	if err != nil {
		return appstoreDevice{}, err
	}
	return appstoreDevice{GUID: guid, Qimei36: qimei36, Link: link}, nil
}

// openAppstoreLinkWithRetry 最多尝试两次建立登记长连接。
func openAppstoreLinkWithRetry(ctx context.Context, guid, qimei36 string, opts appstoreDialOptions) (*appstoreDeviceLink, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = appstoreRegisterTimeout
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("登记应用宝设备 guid 失败: %w", err)
		}
		link, err := openAppstoreLinkFn(ctx, guid, qimei36, opts)
		if err == nil {
			return link, nil
		}
		lastErr = err
		if attempt == 0 {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
				return nil, fmt.Errorf("登记应用宝设备 guid 失败: %w", ctx.Err())
			}
		}
	}
	return nil, fmt.Errorf("登记应用宝设备 guid 失败: %w", lastErr)
}

// appstoreDeviceLink 是某个 guid 在 subscribe 网关上的登记长连接句柄。
// 它可能在连接失效后由 Ensure 重连，但一旦 Close 便不可再用。
type appstoreDeviceLink struct {
	guid    string
	qimei36 string
	opts    appstoreDialOptions

	reopenMu sync.Mutex
	mu       sync.Mutex
	cur      *appstoreLinkConn
	closed   chan struct{}
	closeOne sync.Once
}

// appstoreLinkConn 表示一条实际在线的 TLS WebSocket 连接。
type appstoreLinkConn struct {
	conn     net.Conn
	br       *bufio.Reader
	opts     appstoreDialOptions
	guid     string
	qimei36  string
	writeMu  sync.Mutex
	dead     chan struct{}
	deadOnce sync.Once
	err      error
	// pongCh 由 readLoop 在收到网关 Pong 时信号，供 Verify 等待心跳应答。
	pongCh chan struct{}
}

// establishAppstoreLinkConn 完成拨号、握手、发送登记帧并等待 ack，再发送
// type=2 心跳 Ping + type=5 设备属性帧并等到网关 Pong，才算登记在线。
// 任一步失败都关闭连接并报错，调用方不得在未确认在线时生成二维码或发回调。
// ctx 仅约束建立阶段，连接的存活不绑定 ctx。
func establishAppstoreLinkConn(ctx context.Context, guid, qimei36 string, opts appstoreDialOptions) (*appstoreLinkConn, error) {
	c, err := dialAppstoreSubscribeLink(ctx, opts)
	if err != nil {
		return nil, err
	}
	c.guid = guid
	c.qimei36 = qimei36
	c.pongCh = make(chan struct{}, 1)
	if err := c.sendSubscribeFrame(guid, qimei36); err != nil {
		c.close(err)
		return nil, err
	}
	if err := c.waitAck(guid); err != nil {
		c.close(err)
		return nil, err
	}
	if err := c.sendHeartbeat(); err != nil {
		c.close(err)
		return nil, fmt.Errorf("发送设备心跳帧失败: %w", err)
	}
	if err := c.waitPongSync(); err != nil {
		c.close(err)
		return nil, err
	}
	log.Printf("[appstore] subscribe 设备已在线 guid=%s（登记 ack + 心跳 Pong）", shortGUID(guid))
	return c, nil
}

// openAppstoreLinkConn 建立登记连接并启动保活协程，返回会话持有的长连接句柄。
func openAppstoreLinkConn(ctx context.Context, guid, qimei36 string, opts appstoreDialOptions) (*appstoreDeviceLink, error) {
	c, err := establishAppstoreLinkConn(ctx, guid, qimei36, opts)
	if err != nil {
		return nil, err
	}
	go c.readLoop()
	go c.pingLoop()
	link := &appstoreDeviceLink{
		guid:    guid,
		qimei36: qimei36,
		opts:    opts,
		cur:     c,
		closed:  make(chan struct{}),
	}
	if link.opts.Timeout <= 0 {
		link.opts.Timeout = appstoreRegisterTimeout
	}
	return link, nil
}

// Alive 报告当前是否有一条已登记且未断开的 subscribe 连接。
func (l *appstoreDeviceLink) Alive() bool {
	if l == nil {
		return false
	}
	select {
	case <-l.closed:
		return false
	default:
	}
	l.mu.Lock()
	cur := l.cur
	l.mu.Unlock()
	if cur == nil {
		return false
	}
	select {
	case <-cur.dead:
		return false
	default:
		return true
	}
}

// Err 返回最近一次连接中断的原因；连接在线时为 nil。
func (l *appstoreDeviceLink) Err() error {
	if l == nil {
		return nil
	}
	select {
	case <-l.closed:
		return errAppstoreLinkClosed
	default:
	}
	l.mu.Lock()
	cur := l.cur
	l.mu.Unlock()
	if cur == nil {
		return errAppstoreLinkClosed
	}
	select {
	case <-cur.dead:
		return cur.err
	default:
		return nil
	}
}

// Ensure 确保登记连接在线，语义同 Verify（保留旧名供既有调用方使用）。
func (l *appstoreDeviceLink) Ensure(ctx context.Context) error {
	return l.Verify(ctx)
}

// Verify 在发起 pcyyb_oauth 回调前真正确认登记连接在线：向网关发一轮
// type=2 心跳 + type=5 属性帧并等待 Pong。本地 Alive 只看 dead channel，
// 识别不了 NAT/代理半开；若只查 Alive 就发回调，半开连接会让一次性
// OAuth code 被 403 吃掉且无法重试。验证失败时用同一 guid / qimei36
// 重连并重新走完登记 + 心跳门槛，再返回成功。
func (l *appstoreDeviceLink) Verify(ctx context.Context) error {
	if l == nil {
		return nil
	}
	select {
	case <-l.closed:
		return errAppstoreLinkClosed
	default:
	}
	if ctx == nil {
		ctx = context.Background()
	}
	l.reopenMu.Lock()
	defer l.reopenMu.Unlock()
	select {
	case <-l.closed:
		return errAppstoreLinkClosed
	default:
	}
	if l.Alive() {
		if err := l.pingAndWaitPong(ctx); err == nil {
			return nil
		} else {
			log.Printf("[appstore] 回调前心跳验证失败 guid=%s: %v，尝试重连重登记", shortGUID(l.guid), err)
		}
	}
	nc, err := establishAppstoreLinkConn(ctx, l.guid, l.qimei36, l.opts)
	if err != nil {
		return fmt.Errorf("重新登记应用宝设备失败: %w", err)
	}
	go nc.readLoop()
	go nc.pingLoop()

	l.mu.Lock()
	old := l.cur
	l.cur = nc
	l.mu.Unlock()
	if old != nil {
		old.close(errAppstoreLinkClosed)
	}
	return nil
}

// pingAndWaitPong 在当前连接上发一轮心跳并等待 readLoop 信号的 Pong。
func (l *appstoreDeviceLink) pingAndWaitPong(ctx context.Context) error {
	l.mu.Lock()
	cur := l.cur
	l.mu.Unlock()
	if cur == nil || cur.conn == nil || cur.pongCh == nil {
		return errAppstoreLinkClosed
	}
	// 清空可能滞留的旧 Pong 信号，确保等的是本轮心跳应答。
	select {
	case <-cur.pongCh:
	default:
	}
	if err := cur.sendHeartbeat(); err != nil {
		return err
	}
	timeout := l.opts.Timeout
	if timeout <= 0 || timeout > appstoreRegisterTimeout {
		timeout = appstoreRegisterTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-cur.pongCh:
		return nil
	case <-cur.dead:
		if cur.err != nil {
			return cur.err
		}
		return errAppstoreLinkClosed
	case <-timer.C:
		return errors.New("等待 subscribe 心跳 Pong 超时")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close 关闭登记连接；幂等。会话结束（确认成功 / 过期 / 取消 / 清理）时必须调用，
// 否则连接会一直占用到进程退出。
func (l *appstoreDeviceLink) Close() {
	if l == nil {
		return
	}
	l.closeOne.Do(func() {
		close(l.closed)
		l.mu.Lock()
		cur := l.cur
		l.cur = nil
		l.mu.Unlock()
		if cur != nil {
			cur.close(errAppstoreLinkClosed)
		}
	})
}

func (c *appstoreLinkConn) close(err error) {
	c.deadOnce.Do(func() {
		if err == nil {
			err = errAppstoreLinkClosed
		}
		c.err = err
		close(c.dead)
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
}

// sendSubscribeFrame 发送与官方客户端一致的登记帧 {"guid":..., "type":1, "qimei36":...}。
func (c *appstoreLinkConn) sendSubscribeFrame(guid, qimei36 string) error {
	payload, err := json.Marshal(map[string]any{
		"guid":    guid,
		"type":    appstoreSubscribeFrameType,
		"qimei36": qimei36,
	})
	if err != nil {
		return err
	}
	if err := c.writeFrame(wsOpcodeText, payload); err != nil {
		return fmt.Errorf("发送设备登记帧失败: %w", err)
	}
	return nil
}

// sendHeartbeat 发送一轮设备心跳：带 {"guid":..., "type":2} 载荷的
// WebSocket Ping，紧跟一帧 type=5 设备属性上报。空载荷 Ping 不被网关
// 计为设备心跳，不能替代。
func (c *appstoreLinkConn) sendHeartbeat() error {
	if c == nil || c.conn == nil {
		return errAppstoreLinkClosed
	}
	pingPayload, err := json.Marshal(map[string]any{
		"guid": c.guid,
		"type": appstoreHeartbeatFrameType,
	})
	if err != nil {
		return err
	}
	if err := c.writeFrame(wsOpcodePing, pingPayload); err != nil {
		return err
	}
	attr := appstoreAttributePayload(c.guid, c.qimei36, time.Now())
	if attr != "" {
		if err := c.writeFrame(wsOpcodeText, []byte(attr)); err != nil {
			return err
		}
	}
	return nil
}

// waitPongSync 在 readLoop 启动前同步等待网关对心跳 Ping 的 Pong；
// 期间收到的 ack/推送文本帧跳过，网关 Ping 正常应答。
func (c *appstoreLinkConn) waitPongSync() error {
	timeout := c.opts.Timeout
	if timeout <= 0 || timeout > appstoreRegisterTimeout {
		timeout = appstoreRegisterTimeout
	}
	deadline := time.Now().Add(timeout)
	for i := 0; i < 16; i++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("等待 subscribe 心跳 Pong 超时")
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(remaining))
		op, payload, err := wsReadFrame(c.br)
		if err != nil {
			return fmt.Errorf("等待 subscribe 心跳 Pong 失败: %w", err)
		}
		switch op {
		case wsOpcodePong:
			_ = c.conn.SetReadDeadline(time.Time{})
			return nil
		case wsOpcodePing:
			if err := c.writeFrame(wsOpcodePong, payload); err != nil {
				return fmt.Errorf("应答 subscribe ping 失败: %w", err)
			}
		case wsOpcodeClose:
			return errors.New("subscribe 网关在心跳阶段关闭了连接")
		default:
			// 登记/属性 ack 或网关推送，继续等 Pong。
		}
	}
	return errors.New("subscribe 心跳应答帧数超出预期")
}

// appstoreAttributePayload 构造 type=5 设备属性上报帧，字段与官方
// 应用宝客户端（5.10.7600.6722）保持一致，guid/qimei 与登记帧相同。
func appstoreAttributePayload(guid, qimei string, now time.Time) string {
	ts := now.Unix()
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	payload := map[string]any{
		"attr": map[string]any{
			"env_info": map[string]any{
				"abox_version":             "5.10.1399.1196",
				"androws_version":          "5.10.7600.6722",
				"architecture":             "x64",
				"architecture_machine":     "x64",
				"client_type":              0,
				"cpu_core_number":          8,
				"cpu_model":                "Intel(R) Core(TM) i7 CPU",
				"cpu_vendor":               "GenuineIntel",
				"directx_version":          "",
				"graphics_model":           "",
				"graphics_vendor":          "",
				"guid":                     guid,
				"hyperv_env_state":         0,
				"hyperv_fix_reboot_state":  -2,
				"hyperv_state":             0,
				"image_version":            "5.10.7600.2878",
				"is_auto_pre_download":     1,
				"is_open_market":           1,
				"is_support_hyperv":        1,
				"locale":                   "zh-CN",
				"login_openid":             "",
				"login_type":               "",
				"main_version":             "5.10.76.60",
				"max_disk_size":            0,
				"media_channel":            "2100100012",
				"oem_type":                 0,
				"physical_cpu_core_number": 8,
				"physical_memory":          16,
				"qimei":                    qimei,
				"region":                   "CN",
				"system_version":           "10.0.26300",
				"vt_state":                 1,
				"yyb_install_time":         ts,
				"yyb_open_time":            ts,
			},
			"ext_info":            map[string]any{"cmd_attr": `{"window_status":"1"}`},
			"installed_game_list": []any{},
			"running_game_list":   []any{},
		},
		"guid": guid,
		"type": appstoreAttributeFrameType,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(data)
}

// subscribeAck 是网关对登记帧的应答。Ret 用指针区分"字段缺失的推送帧"
// 与"Ret=0 的真 ack"，避免把任意文本帧误判为登记成功。
type subscribeAck struct {
	Ret *int   `json:"Ret"`
	Msg string `json:"Msg"`
}

// waitAck 等待网关对登记帧的 ack（{"Ret":0,"Msg":"ok"}）；期间收到的 ping 会被应答。
func (c *appstoreLinkConn) waitAck(guid string) error {
	timeout := c.opts.Timeout
	if timeout <= 0 {
		timeout = appstoreRegisterTimeout
	}
	deadline := time.Now().Add(timeout)
	for i := 0; i < 8; i++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("等待 subscribe 登记应答超时")
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(remaining))
		op, payload, err := wsReadFrame(c.br)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				// 网关未返回 ack 但连接仍然在线：登记帧已送达即可，不因此阻断扫码。
				log.Printf("[appstore] subscribe 登记应答等待超时（%s），继续使用当前连接", guid)
				_ = c.conn.SetReadDeadline(time.Time{})
				return nil
			}
			return fmt.Errorf("读取 subscribe 登记应答失败: %w", err)
		}
		switch op {
		case wsOpcodePing:
			if err := c.writeFrame(wsOpcodePong, payload); err != nil {
				return fmt.Errorf("应答 subscribe ping 失败: %w", err)
			}
		case wsOpcodeClose:
			return errors.New("subscribe 网关在登记阶段关闭了连接")
		case wsOpcodeText, wsOpcodeBinary:
			var ack subscribeAck
			if err := json.Unmarshal(payload, &ack); err != nil || ack.Ret == nil {
				// 非登记 ack 的网关推送，继续等待真正的 ack。
				continue
			}
			if *ack.Ret != 0 {
				return fmt.Errorf("subscribe 登记被拒绝: Ret=%d Msg=%s", *ack.Ret, ack.Msg)
			}
			log.Printf("[appstore] subscribe 登记 ack guid=%s Ret=0 Msg=%s", shortGUID(guid), ack.Msg)
			_ = c.conn.SetReadDeadline(time.Time{})
			return nil
		}
	}
	return errors.New("subscribe 登记应答帧数超出预期")
}

// readLoop 持续读取网关帧：应答 ping、响应 close，并把读取超时/错误视为连接失效。
func (c *appstoreLinkConn) readLoop() {
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(appstoreLinkReadTimeout))
		op, payload, err := wsReadFrame(c.br)
		if err != nil {
			c.close(fmt.Errorf("subscribe 连接读取失败: %w", err))
			return
		}
		switch op {
		case wsOpcodePing:
			if err := c.writeFrame(wsOpcodePong, payload); err != nil {
				c.close(fmt.Errorf("subscribe 应答 ping 失败: %w", err))
				return
			}
		case wsOpcodeClose:
			_ = c.writeFrame(wsOpcodeClose, nil)
			c.close(errAppstoreLinkClosed)
			return
		case wsOpcodePong:
			// 心跳应答：信号给 Verify 的等待方（无等待方时丢弃即可）。
			select {
			case c.pongCh <- struct{}{}:
			default:
			}
		case wsOpcodeText, wsOpcodeBinary:
			// 属性 ack 或网关业务通知，当前无需处理。
		}
	}
}

// pingLoop 周期性发送 type=2 心跳 Ping + type=5 属性帧，维持网关侧
// 设备在线状态（空载荷 Ping 不计为设备心跳）。
func (c *appstoreLinkConn) pingLoop() {
	ticker := time.NewTicker(appstoreLinkPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.dead:
			return
		case <-ticker.C:
			if err := c.sendHeartbeat(); err != nil {
				c.close(fmt.Errorf("subscribe 保活心跳失败: %w", err))
				return
			}
		}
	}
}

// writeFrame 以客户端身份（必须掩码）写入一个完整 WebSocket 帧。
func (c *appstoreLinkConn) writeFrame(opcode byte, payload []byte) error {
	timeout := c.opts.Timeout
	if timeout <= 0 {
		timeout = appstoreRegisterTimeout
	}
	frame, err := encodeClientWSFrame(opcode, payload)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := c.conn.Write(frame); err != nil {
		return err
	}
	return nil
}

func encodeClientWSFrame(opcode byte, payload []byte) ([]byte, error) {
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return nil, err
	}
	frame := []byte{0x80 | opcode}
	n := len(payload)
	switch {
	case n <= 125:
		frame = append(frame, byte(0x80|n))
	case n <= 0xffff:
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		frame = append(frame, ext[:]...)
	}
	frame = append(frame, mask[:]...)
	body := make([]byte, n)
	copy(body, payload)
	for i := range body {
		body[i] ^= mask[i%4]
	}
	return append(frame, body...), nil
}

// wsReadFrame 读取一个完整 WebSocket 帧（自动拼接分片），返回 opcode 与载荷。
func wsReadFrame(br *bufio.Reader) (byte, []byte, error) {
	var (
		opcode  byte
		message []byte
	)
	for {
		var header [2]byte
		if _, err := io.ReadFull(br, header[:]); err != nil {
			return 0, nil, err
		}
		fin := header[0]&0x80 != 0
		op := header[0] & 0x0f
		masked := header[1]&0x80 != 0
		length := int64(header[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if length > 1<<20 {
			return 0, nil, fmt.Errorf("subscribe 帧过大: %d 字节", length)
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		// 控制帧（ping/pong/close）不参与分片，直接返回。
		if op >= wsOpcodeClose {
			return op, payload, nil
		}
		if op != 0 {
			opcode = op
		}
		message = append(message, payload...)
		if fin {
			return opcode, message, nil
		}
	}
}

// dialAppstoreSubscribeLink 建立 TLS 连接并完成 WebSocket 握手，返回可用于读写帧的连接。
func dialAppstoreSubscribeLink(ctx context.Context, opts appstoreDialOptions) (*appstoreLinkConn, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = appstoreRegisterTimeout
	}
	u, err := url.Parse(appstoreSubscribeURLVar)
	if err != nil {
		return nil, err
	}
	raw, err := dialAppstoreSubscribe(ctx, u, opts)
	if err != nil {
		return nil, err
	}
	br, err := wsHandshake(raw, u, opts.Timeout)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &appstoreLinkConn{conn: raw, br: br, opts: opts, dead: make(chan struct{})}, nil
}

// dialAppstoreSubscribe 完成 TCP（可经代理）+ TLS 握手，返回 tls.Conn。
func dialAppstoreSubscribe(ctx context.Context, u *url.URL, opts appstoreDialOptions) (net.Conn, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = appstoreRegisterTimeout
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("subscribe URL 缺少主机名: %q", u.String())
	}
	port := 443
	if rawPort := u.Port(); rawPort != "" {
		parsedPort, err := strconv.Atoi(rawPort)
		if err != nil || parsedPort <= 0 || parsedPort > 65535 {
			return nil, fmt.Errorf("subscribe URL 端口无效: %q", rawPort)
		}
		port = parsedPort
	}

	proxyValue := strings.TrimSpace(opts.ProxyValue)
	fallbackDirect := opts.FallbackDirect
	if proxyValue == "" {
		envProxy, err := resolveEnvSubscribeProxy(u)
		if err != nil {
			return nil, err
		}
		proxyValue = envProxy
		fallbackDirect = false
	}

	dialCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	raw, err := protocol.DialTCP(dialCtx, hostname, port, opts.Timeout, proxyValue, fallbackDirect)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", net.JoinHostPort(hostname, strconv.Itoa(port)), err)
	}
	deadline, ok := dialCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(opts.Timeout)
	}
	_ = raw.SetDeadline(deadline)

	var cfg *tls.Config
	if appstoreSubscribeTLSConfig != nil {
		cfg = appstoreSubscribeTLSConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = hostname
		}
	} else {
		cfg = &tls.Config{ServerName: hostname, MinVersion: tls.VersionTLS12}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(dialCtx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS 握手失败: %w", err)
	}
	return conn, nil
}

// wsHandshake 发送 HTTP Upgrade 请求并校验 101 响应与 Sec-WebSocket-Accept。
func wsHandshake(conn net.Conn, u *url.URL, timeout time.Duration) (*bufio.Reader, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"User-Agent: " + appstoreUserAgent + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, fmt.Errorf("发送握手失败: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReaderSize(conn, 16<<10)
	var respHead []byte
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("读取握手响应失败: %w", err)
		}
		respHead = append(respHead, line...)
		if len(respHead) > 8192 {
			return nil, fmt.Errorf("握手响应异常膨胀")
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	head := string(respHead)
	if !strings.Contains(head, " 101 ") && !strings.Contains(head, "101\r\n") {
		first := strings.SplitN(head, "\r\n", 2)[0]
		return nil, fmt.Errorf("subscribe 握手被拒: %s", strings.TrimSpace(first))
	}
	want := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + websocketGUID)))
	if !strings.Contains(strings.ToLower(head), strings.ToLower(want)) {
		return nil, fmt.Errorf("subscribe 握手 Accept 校验失败")
	}
	// 握手响应之后网关可能立刻推送 ack 等帧，必须把同一个 reader 交给调用方，
	// 否则这些字节会随临时 reader 一起丢失。
	return br, nil
}

func sha1Sum(data []byte) []byte {
	s := sha1.Sum(data)
	return s[:]
}

// resolveEnvSubscribeProxy 读取 HTTPS_PROXY / ALL_PROXY / NO_PROXY 环境变量，
// 使设备登记与 Docker / 容器内的常规出网代理配置保持一致。
func resolveEnvSubscribeProxy(target *url.URL) (string, error) {
	if target != nil {
		for _, k := range []string{"NO_PROXY", "no_proxy"} {
			if noProxy := strings.TrimSpace(os.Getenv(k)); noProxy != "" && hostMatchesNoProxy(target.Hostname(), noProxy) {
				return "", nil
			}
		}
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return normalizeEnvSubscribeProxy(v)
		}
	}
	return "", nil
}

func normalizeEnvSubscribeProxy(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http-connect://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("代理地址无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	var defaultPort string
	switch scheme {
	case "http", "https", "http-connect":
		scheme = "http-connect"
		defaultPort = "80"
	case "socks5", "socks5h":
		scheme = "socks5"
		defaultPort = "1080"
	default:
		return "", fmt.Errorf("不支持的代理协议 %q（仅支持 http / https / http-connect / socks5 / socks5h）", u.Scheme)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return "", fmt.Errorf("代理地址缺少主机名: %q", raw)
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	normalized := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(hostname, port),
	}
	// 当前协议层拨号不支持代理鉴权，带用户名密码的代理显式报错而不是静默失败。
	if u.User != nil {
		return "", fmt.Errorf("代理地址包含鉴权信息，当前协议层暂不支持带鉴权的代理")
	}
	return normalized.String(), nil
}

func hostMatchesNoProxy(host, noProxy string) bool {
	host = strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if host == "" {
		return false
	}
	for _, entry := range strings.Split(noProxy, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if strings.HasPrefix(entry, "[") {
			if end := strings.Index(entry, "]"); end > 0 {
				entry = entry[1:end]
			}
		} else if colon := strings.LastIndex(entry, ":"); colon >= 0 && !strings.Contains(entry[:colon], ":") {
			entry = entry[:colon]
		}
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, ".") {
			trimmed := strings.TrimPrefix(entry, ".")
			if host == trimmed || strings.HasSuffix(host, entry) {
				return true
			}
			continue
		}
		if host == entry || strings.HasSuffix(host, "."+entry) {
			return true
		}
	}
	return false
}
