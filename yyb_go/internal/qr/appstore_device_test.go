package qr

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// newStubLink 返回一条不依赖真实网络、被视为"在线"的登记长连接（仅用于测试）。
func newStubLink(guid, qimei36 string) *appstoreDeviceLink {
	return &appstoreDeviceLink{
		guid:    guid,
		qimei36: qimei36,
		opts:    appstoreDialOptions{Timeout: time.Second},
		cur:     &appstoreLinkConn{dead: make(chan struct{})},
		closed:  make(chan struct{}),
	}
}

func stubAppstoreRegister(t *testing.T) func() []string {
	t.Helper()
	orig := openAppstoreLinkFn
	var mu sync.Mutex
	var recorded []string
	openAppstoreLinkFn = func(_ context.Context, guid, qimei36 string, _ appstoreDialOptions) (*appstoreDeviceLink, error) {
		mu.Lock()
		recorded = append(recorded, guid)
		mu.Unlock()
		return newStubLink(guid, qimei36), nil
	}
	t.Cleanup(func() { openAppstoreLinkFn = orig })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), recorded...)
	}
}

// 新账号每次分配独立 UUIDv4、统一使用固定真实 qimei36 并登记为在线长连接；已绑定设备复用 guid；非法 guid 报错。
func TestAppstoreDeviceNormalizationAndResolve(t *testing.T) {
	const (
		validGUID  = "3fe3a92a0f5c32debd8dc2f8df1c2192"
		validQimei = "40c13e04ccc4ffd286e095a9300015718618"
	)

	gotGUID, err := normalizeAppstoreGUID(" 3FE3A92A-0F5C-32DE-BD8D-C2F8DF1C2192 ")
	if err != nil || gotGUID != validGUID {
		t.Fatalf("normalizeAppstoreGUID() = %q, err=%v", gotGUID, err)
	}
	for _, bad := range []string{"", "zzzz", "0123", strings.Repeat("g", 32)} {
		if _, err := normalizeAppstoreGUID(bad); err == nil {
			t.Fatalf("expected error for malformed guid %q", bad)
		}
	}
	if q := normalizeAppstoreQimei36(strings.ToUpper(validQimei)); q != validQimei {
		t.Fatalf("normalizeAppstoreQimei36() = %q", q)
	}

	registered := stubAppstoreRegister(t)

	dev1, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !hex32RE.MatchString(dev1.GUID) || !hex32RE.MatchString(dev2.GUID) || dev1.GUID == dev2.GUID {
		t.Fatalf("expected distinct 32-hex guids, got %+v and %+v", dev1, dev2)
	}
	// UUIDv4 版本位与变体位应与官方客户端一致。
	if dev1.GUID[12] != '4' {
		t.Fatalf("guid %q is not UUIDv4 (version nibble = %q)", dev1.GUID, dev1.GUID[12])
	}
	// qimei36 必须是统一的固定真实设备指纹（随机值会被网关 403），
	// 且登记帧/心跳帧/回调 Cookie 使用同一值。
	for _, dev := range []appstoreDevice{dev1, dev2} {
		if dev.Qimei36 != validQimei || dev.Link == nil || dev.Link.qimei36 != dev.Qimei36 {
			t.Fatalf("device = %+v, want fixed qimei36 %s bound to link", dev, validQimei)
		}
		dev.Link.Close()
	}

	reused, err := resolveAppstoreDevice(context.Background(), validGUID, validQimei, appstoreDialOptions{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if reused.GUID != validGUID || reused.Qimei36 != validQimei || reused.Link != nil {
		t.Fatalf("reused = %+v", reused)
	}
	if got := registered(); len(got) != 2 {
		t.Fatalf("registered count = %d, want 2", len(got))
	}

	rereg, err := resolveAppstoreDevice(context.Background(), validGUID, validQimei, appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := registered(); len(got) != 3 || got[2] != validGUID {
		t.Fatalf("registered = %v, want 3rd entry %s", got, validGUID)
	}
	if rereg.Link == nil {
		t.Fatal("bound device must be re-registered as an online link")
	}
	rereg.Link.Close()

	// 已绑定但缺少 qimei36、或存的是旧随机值时，一律改用固定真实指纹。
	noQimei, err := resolveAppstoreDevice(context.Background(), validGUID, "0123456789abcdef0123456789abcdef0123", appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if noQimei.Qimei36 != validQimei {
		t.Fatalf("qimei36 = %q, want fixed %q", noQimei.Qimei36, validQimei)
	}
	noQimei.Link.Close()

	if _, err := resolveAppstoreDevice(context.Background(), "not-hex", "", appstoreDialOptions{}, true, false); err == nil {
		t.Fatal("expected error for malformed bound guid")
	}

	// offline 模式（测试）直接生成 guid / qimei36，不登记也不持连接。
	before := len(registered())
	offlineDev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{}, true, true)
	if err != nil || !hex32RE.MatchString(offlineDev.GUID) || offlineDev.Link != nil {
		t.Fatalf("offline device = %+v, err=%v", offlineDev, err)
	}
	if len(registered()) != before {
		t.Fatal("offline mode must not register")
	}
}

type recordedRegisterFrame struct {
	GUID    string  `json:"guid"`
	Type    float64 `json:"type"`
	Qimei36 string  `json:"qimei36"`
}

// startMockSubscribeWSServer 启动一个本地 TLS WebSocket 服务，模拟 subscribe 设备网关：
// 对登记帧回复 {"Ret":0,"Msg":"ok"}，应答 ping，并保持连接直到客户端主动关闭。
func startMockSubscribeWSServer(t *testing.T) (addr string, clientTLS *tls.Config, frames func() []recordedRegisterFrame) {
	t.Helper()
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	cert := seed.Certificate()
	certs := seed.TLS.Certificates
	seed.Close()

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	clientTLS = &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certs,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var got []recordedRegisterFrame

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.URL.Path != "/pcyyb/subscribe" {
					_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if ua := req.Header.Get("User-Agent"); !strings.Contains(ua, "YYBAppClient/") {
					_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
					return
				}
				key := req.Header.Get("Sec-WebSocket-Key")
				if key == "" {
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				sum := sha1.Sum([]byte(key + websocketGUID))
				accept := base64.StdEncoding.EncodeToString(sum[:])
				resp := "HTTP/1.1 101 Switching Protocols\r\n" +
					"Upgrade: websocket\r\n" +
					"Connection: Upgrade\r\n" +
					"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
				if _, err := io.WriteString(c, resp); err != nil {
					return
				}
				for {
					op, payload, err := readClientWSFrame(br)
					if err != nil {
						return
					}
					switch op {
					case wsOpcodePing:
						if err := writeServerWSFrame(c, wsOpcodePong, payload); err != nil {
							return
						}
					case wsOpcodeClose:
						_ = writeServerWSFrame(c, wsOpcodeClose, nil)
						return
					case wsOpcodeText:
						var msg recordedRegisterFrame
						if err := json.Unmarshal(payload, &msg); err != nil {
							return
						}
						mu.Lock()
						got = append(got, msg)
						mu.Unlock()
						// 与网关一致：登记帧之后立刻回 ack，验证握手缓冲区被正确复用。
						if err := writeServerWSFrame(c, wsOpcodeText, []byte(`{"Ret":0,"Msg":"ok"}`)); err != nil {
							return
						}
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), clientTLS, func() []recordedRegisterFrame {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRegisterFrame(nil), got...)
	}
}

// readClientWSFrame 读取一个客户端（带掩码）WebSocket 帧。
func readClientWSFrame(r io.Reader) (byte, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	op := header[0] & 0x0f
	masked := header[1]&0x80 != 0
	length := int64(header[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

// writeServerWSFrame 以服务端身份（不掩码）写入一个 WebSocket 帧。
func writeServerWSFrame(w io.Writer, op byte, payload []byte) error {
	frame := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n <= 125:
		frame = append(frame, byte(n))
	case n <= 0xffff:
		frame = append(frame, 126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		frame = append(frame, ext[:]...)
	}
	frame = append(frame, payload...)
	_, err := w.Write(frame)
	return err
}

// 真实握手链路：向本地模拟网关发送 guid/type=1/qimei36 登记帧，收到 ack 后连接必须保持在线。
func TestAppstoreSubscribeLinkRegistersAndStaysOpen(t *testing.T) {
	addr, clientTLS, frames := startMockSubscribeWSServer(t)

	origURL := appstoreSubscribeURLVar
	appstoreSubscribeURLVar = "wss://" + addr + "/pcyyb/subscribe"
	t.Cleanup(func() { appstoreSubscribeURLVar = origURL })
	origTLS := appstoreSubscribeTLSConfig
	appstoreSubscribeTLSConfig = clientTLS
	t.Cleanup(func() { appstoreSubscribeTLSConfig = origTLS })

	dev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{Timeout: 5 * time.Second}, true, false)
	if err != nil {
		t.Fatalf("resolveAppstoreDevice() error = %v", err)
	}
	if !hex32RE.MatchString(dev.GUID) || !hex36RE.MatchString(dev.Qimei36) {
		t.Fatalf("device identity = %+v", dev)
	}
	t.Cleanup(dev.Link.Close)

	// 登记序列必须是 type=1 登记帧 + type=5 属性帧（中间还有 type=2
	// 心跳 Ping，mock 网关已回 Pong，否则 resolve 就会失败）。
	got := waitForFrames(t, frames, 2)
	if got[0].GUID != dev.GUID || got[0].Type != 1 || got[0].Qimei36 != dev.Qimei36 {
		t.Fatalf("subscribe frame = %+v, want guid=%s type=1 qimei36=%s", got[0], dev.GUID, dev.Qimei36)
	}
	if got[1].GUID != dev.GUID || got[1].Type != 5 {
		t.Fatalf("attribute frame = %+v, want guid=%s type=5", got[1], dev.GUID)
	}
	if dev.Qimei36 != defaultAppstoreQimei36 {
		t.Fatalf("qimei36 = %q, want fixed %q", dev.Qimei36, defaultAppstoreQimei36)
	}

	// 登记完成后连接必须仍然在线（旧实现在此处已经关闭连接，导致回调 403）。
	time.Sleep(300 * time.Millisecond)
	if !dev.Link.Alive() {
		t.Fatalf("subscribe link must stay open after registration, err=%v", dev.Link.Err())
	}
	// 回调前 Verify 发一轮心跳等 Pong，但不得重复发送 type=1 登记帧。
	if err := dev.Link.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure() on live link = %v", err)
	}
	type1 := 0
	for _, f := range frames() {
		if f.Type == 1 {
			type1++
		}
	}
	if type1 != 1 {
		t.Fatalf("live link must not re-register, type=1 frames = %d, all = %+v", type1, frames())
	}

	dev.Link.Close()
	if dev.Link.Alive() {
		t.Fatal("link must be dead after Close")
	}
	if err := dev.Link.Ensure(context.Background()); !errors.Is(err, errAppstoreLinkClosed) {
		t.Fatalf("Ensure() after Close = %v, want errAppstoreLinkClosed", err)
	}
}

// 连接意外断开后，Ensure 必须用同一 guid / qimei36 重连并重新登记。
func TestAppstoreLinkEnsureReconnects(t *testing.T) {
	addr, clientTLS, frames := startMockSubscribeWSServer(t)

	origURL := appstoreSubscribeURLVar
	appstoreSubscribeURLVar = "wss://" + addr + "/pcyyb/subscribe"
	t.Cleanup(func() { appstoreSubscribeURLVar = origURL })
	origTLS := appstoreSubscribeTLSConfig
	appstoreSubscribeTLSConfig = clientTLS
	t.Cleanup(func() { appstoreSubscribeTLSConfig = origTLS })

	dev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{Timeout: 5 * time.Second}, true, false)
	if err != nil {
		t.Fatalf("resolveAppstoreDevice() error = %v", err)
	}
	t.Cleanup(dev.Link.Close)
	waitForFrames(t, frames, 2)

	// 模拟网关侧断开。
	dev.Link.mu.Lock()
	dev.Link.cur.close(errors.New("mock network reset"))
	dev.Link.mu.Unlock()
	if dev.Link.Alive() {
		t.Fatal("link must be reported dead after connection reset")
	}

	if err := dev.Link.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	if !dev.Link.Alive() {
		t.Fatalf("link must be alive after Ensure, err=%v", dev.Link.Err())
	}
	// 重连后应再次出现 type=1 登记帧（同 guid / 同固定 qimei36），
	// 其后跟 type=5 属性帧。
	got := waitForFrames(t, frames, 4)
	var registrations []recordedRegisterFrame
	for _, f := range got {
		if f.Type == 1 {
			registrations = append(registrations, f)
		}
	}
	if len(registrations) != 2 || registrations[1].GUID != dev.GUID || registrations[1].Qimei36 != dev.Qimei36 {
		t.Fatalf("re-registration frames = %+v, all = %+v", registrations, got)
	}
}

// 回调前若登记连接已不可用，必须在消费一次性 code 之前失败并给出可诊断原因。
func TestExchangeAppstoreFailsEarlyWhenDeviceLinkClosed(t *testing.T) {
	sess := newCallbackSession(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatal("callback must not be sent when device link is closed")
		return nil, errors.New("unreachable")
	}))
	link := newStubLink(sess.State, sess.Qimei36)
	link.Close()
	sess.deviceLink = link

	_, err := exchangeAppstore(context.Background(), sess)
	var cbErr *AppstoreCallbackError
	if !errors.As(err, &cbErr) {
		t.Fatalf("want AppstoreCallbackError, got %v", err)
	}
	if cbErr.Status != 0 || !strings.Contains(cbErr.Reason, "设备登记连接不可用") {
		t.Fatalf("callback error = %+v", cbErr)
	}
}

func waitForFrames(t *testing.T, frames func() []recordedRegisterFrame, n int) []recordedRegisterFrame {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := frames(); len(got) >= n {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("subscribe frames = %+v, want at least %d", frames(), n)
	return nil
}

// Client 分配设备时必须先登记为在线长连接，再以 guid 作为 OAuth state；已绑定设备复用。
func TestClientResolveDeviceRegistersAndReuses(t *testing.T) {
	registered := stubAppstoreRegister(t)
	c := &Client{timeout: 5 * time.Second}
	dev, err := c.resolveDevice(context.Background(), "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := registered(); len(got) != 1 || got[0] != dev.GUID {
		t.Fatalf("registered = %v, device guid = %q", got, dev.GUID)
	}
	if !hex36RE.MatchString(dev.Qimei36) || dev.Link == nil || !dev.Link.Alive() {
		t.Fatalf("fresh device = %+v, want 36-hex qimei36 and live link", dev)
	}
	dev.Link.Close()

	// 已绑定设备：复用并补发登记，不生成新 guid。
	calls := stubAppstoreRegister(t)
	bound, err := c.resolveDevice(context.Background(), dev.GUID, strings.Repeat("ab", 18), true)
	if err != nil {
		t.Fatal(err)
	}
	// 绑定的旧随机 qimei36 被忽略，统一改用固定真实指纹。
	if bound.GUID != dev.GUID || bound.Qimei36 != defaultAppstoreQimei36 || bound.Link == nil {
		t.Fatalf("bound device = %+v", bound)
	}
	if got := calls(); len(got) != 1 || got[0] != dev.GUID {
		t.Fatalf("expected one re-registration of bound guid, got %v", got)
	}
	bound.Link.Close()

	// 离线模式不登记、不持连接，但仍生成完整设备标识。
	c.offlineMint = true
	offline, err := c.resolveDevice(context.Background(), "", "", true)
	if err != nil || offline.Link != nil || !hex36RE.MatchString(offline.Qimei36) {
		t.Fatalf("offline device = %+v, err=%v", offline, err)
	}
}

func TestEnvSubscribeProxyNormalization(t *testing.T) {
	if v, err := normalizeEnvSubscribeProxy("http://127.0.0.1:7890"); err != nil || v != "http-connect://127.0.0.1:7890" {
		t.Fatalf("http proxy = %q, err=%v", v, err)
	}
	if v, err := normalizeEnvSubscribeProxy("socks5h://127.0.0.1:1080"); err != nil || v != "socks5://127.0.0.1:1080" {
		t.Fatalf("socks proxy = %q, err=%v", v, err)
	}
	if v, err := normalizeEnvSubscribeProxy("127.0.0.1:7890"); err != nil || v != "http-connect://127.0.0.1:7890" {
		t.Fatalf("bare proxy = %q, err=%v", v, err)
	}
	if _, err := normalizeEnvSubscribeProxy("ftp://127.0.0.1:21"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	if _, err := normalizeEnvSubscribeProxy("http://user:pass@127.0.0.1:7890"); err == nil {
		t.Fatal("expected error for proxy credentials")
	}
	if !hostMatchesNoProxy("yybadaccessuse.3g.qq.com", ".3g.qq.com,localhost") {
		t.Fatal("expected NO_PROXY suffix match")
	}
	if hostMatchesNoProxy("yybadaccessuse.3g.qq.com", "example.com") {
		t.Fatal("unexpected NO_PROXY match")
	}
}
