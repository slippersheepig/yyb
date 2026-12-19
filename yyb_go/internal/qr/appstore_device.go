package qr

// 应用宝设备登记：扫码前连 subscribe 长连接，发 type=1 登记帧、
// type=2 心跳 Ping、type=5 属性帧并等 Pong，回调完成前保持在线。
// 设备身份（guid / qimei36）的分配与签发策略见 appstore_identity.go。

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
	"sync/atomic"
	"time"

	"yyb_go/internal/protocol"
)

const (
	appstoreSubscribeURL       = "wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe"
	appstoreRegisterTimeout    = 15 * time.Second
	appstoreLinkPingInterval   = 60 * time.Second
	appstoreLinkReadTimeout    = 150 * time.Second
	appstorePongFreshWindow    = 90 * time.Second
	websocketGUID              = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	appstoreSubscribeFrameType = 1
	appstoreHeartbeatFrameType = 2
	appstoreAttributeFrameType = 5
)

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
	Link    *appstoreDeviceLink
}

type appstoreDialOptions struct {
	ProxyValue     string
	FallbackDirect bool
	Timeout        time.Duration
}

var (
	appstoreSubscribeURLVar    = appstoreSubscribeURL
	appstoreSubscribeTLSConfig *tls.Config
	openAppstoreLinkFn         = openAppstoreLinkConn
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

func newAppstoreGUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[:]), nil
}

func subscribeProxyMode(opts appstoreDialOptions) string {
	if strings.TrimSpace(opts.ProxyValue) != "" {
		return "tcp-proxy"
	}
	u, err := url.Parse(appstoreSubscribeURLVar)
	if err == nil {
		if envProxy, err := resolveEnvSubscribeProxy(u); err == nil && envProxy != "" {
			return "env-proxy"
		}
	}
	return "direct"
}

func shortGUID(guid string) string {
	if len(guid) > 8 {
		return guid[:8] + "…"
	}
	return guid
}

// resolveAppstoreDevice 为当前扫码会话分配或复用设备身份，并保证返回的 qimei36
// 与登记连接携带的值完全一致：
//   - boundGUID 非空时复用账号既有 guid；其绑定的 qimei36 若缺失、为旧共享值
//     （已风控）或非 PC 型，则为该 guid 重新签发；
//   - boundGUID 为空时生成新的独立 guid 并签发 qimei36；
//   - 配置了 YYB_APPSTORE_QIMEI36 时统一使用该自有真实设备值。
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
	qimei36 := ""
	if strings.TrimSpace(boundGUID) != "" {
		if profile := currentAppstoreProfile(); profile.Qimei36 != "" {
			qimei36 = profile.Qimei36
		} else if q := normalizeAppstoreQimei36(boundQimei); q != "" && !IsLegacySharedAppstoreQimei36(q) && IsPCAppstoreQimei36(q) {
			qimei36 = q
		}
	}
	if qimei36 == "" {
		if offline {
			qimei36 = derivedQimei36(guid)
		} else {
			minted, err := mintPCQimei36Fn(ctx, guid, qimeiProxyHTTPClient(opts.ProxyValue, opts.Timeout))
			if err != nil {
				return appstoreDevice{}, fmt.Errorf("签发应用宝设备 qimei36 失败: %w", err)
			}
			qimei36 = minted.Qimei36
		}
	}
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

type appstoreLinkConn struct {
	conn       net.Conn
	br         *bufio.Reader
	opts       appstoreDialOptions
	guid       string
	qimei36    string
	writeMu    sync.Mutex
	dead       chan struct{}
	deadOnce   sync.Once
	err        error
	pongCh     chan struct{}
	lastPongAt int64
}

func establishAppstoreLinkConn(ctx context.Context, guid, qimei36 string, opts appstoreDialOptions) (*appstoreLinkConn, error) {
	c, err := dialAppstoreSubscribeLink(ctx, guid, qimei36, opts)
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
	atomic.StoreInt64(&c.lastPongAt, time.Now().Unix())
	log.Printf("[appstore] subscribe 设备已在线 guid=%s local=%s remote=%s proxy=%s",
		shortGUID(guid), c.conn.LocalAddr(), c.conn.RemoteAddr(), subscribeProxyMode(opts))
	return c, nil
}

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

func (l *appstoreDeviceLink) Ensure(ctx context.Context) error {
	return l.Verify(ctx)
}

// Verify 在回调前确认登记连接在线；Pong 过期才补发心跳，失败则同 guid 重连。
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
		l.mu.Lock()
		cur := l.cur
		l.mu.Unlock()
		if cur != nil && time.Since(time.Unix(atomic.LoadInt64(&cur.lastPongAt), 0)) < appstorePongFreshWindow {
			return nil
		}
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

func (l *appstoreDeviceLink) pingAndWaitPong(ctx context.Context) error {
	l.mu.Lock()
	cur := l.cur
	l.mu.Unlock()
	if cur == nil || cur.conn == nil || cur.pongCh == nil {
		return errAppstoreLinkClosed
	}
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
		}
	}
	return errors.New("subscribe 心跳应答帧数超出预期")
}

// appstoreEnvInstallTime 是属性帧上报的应用宝安装时间（固定值，与签发画像的宿主版本对齐）。
const appstoreEnvInstallTime = 1797606535

// appstoreAttributePayload 构造应用宝订阅通道的设备属性上报帧（type=5）。
func appstoreAttributePayload(guid, qimei string, now time.Time) string {
	_ = now
	payload := map[string]any{
		"attr": map[string]any{
			"env_info": map[string]any{
				"abox_version":             "5.10.1399.1196",
				"androws_version":          "5.10.8300.6980",
				"architecture":             "x64",
				"architecture_machine":     "x64",
				"client_type":              0,
				"cpu_core_number":          28,
				"cpu_model":                "Intel(R) Core(TM) i7-14700",
				"cpu_vendor":               "Intel",
				"directx_version":          "",
				"graphics_model":           "",
				"graphics_vendor":          "UNKNOWN",
				"guid":                     guid,
				"hyperv_env_state":         1,
				"hyperv_fix_reboot_state":  -2,
				"hyperv_state":             1,
				"image_version":            "5.10.8300.3027",
				"is_auto_pre_download":     1,
				"is_open_market":           1,
				"is_support_hyperv":        1,
				"locale":                   "zh-CN",
				"login_openid":             "",
				"login_type":               "",
				"main_version":             "5.10.83.10",
				"max_disk_size":            int64(307578544128),
				"media_channel":            "2100100012",
				"oem_type":                 0,
				"physical_cpu_core_number": 20,
				"physical_memory":          32,
				"qimei":                    qimei,
				"region":                   "CN",
				"system_version":           "10.0.26300",
				"vt_state":                 1,
				"yyb_install_time":         appstoreEnvInstallTime,
				"yyb_open_time":            0,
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

type subscribeAck struct {
	Ret *int   `json:"Ret"`
	Msg string `json:"Msg"`
}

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
			atomic.StoreInt64(&c.lastPongAt, time.Now().Unix())
			select {
			case c.pongCh <- struct{}{}:
			default:
			}
		case wsOpcodeText, wsOpcodeBinary:
		}
	}
}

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

func dialAppstoreSubscribeLink(ctx context.Context, guid, qimei36 string, opts appstoreDialOptions) (*appstoreLinkConn, error) {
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
	br, err := wsHandshake(raw, u, opts.Timeout, appstoreDeviceCookies(guid, qimei36))
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &appstoreLinkConn{conn: raw, br: br, opts: opts, dead: make(chan struct{})}, nil
}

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

// wsHandshake 完成 subscribe 的 WebSocket 握手；cookies 为与回调一致的设备身份
// （guid / qimei36，配置了自有设备时附带灯塔 Cookie 与 yybClient-id）。
func wsHandshake(conn net.Conn, u *url.URL, timeout time.Duration, cookies []appstoreDeviceCookie) (*bufio.Reader, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	cookieHeader := ""
	if len(cookies) > 0 {
		parts := make([]string, 0, len(cookies))
		for _, c := range cookies {
			parts = append(parts, c.Name+"="+c.Value)
		}
		cookieHeader = "Cookie: " + strings.Join(parts, "; ") + "\r\n"
	}

	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"User-Agent: " + appstoreUserAgent + "\r\n" +
		cookieHeader + "\r\n"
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
	return br, nil
}

func sha1Sum(data []byte) []byte {
	s := sha1.Sum(data)
	return s[:]
}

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
