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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func stubAppstoreRegister(t *testing.T) func() []string {
	t.Helper()
	orig := registerAppstoreGUIDFn
	var mu sync.Mutex
	var recorded []string
	registerAppstoreGUIDFn = func(_ context.Context, guid string, _ appstoreDialOptions) error {
		mu.Lock()
		recorded = append(recorded, guid)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { registerAppstoreGUIDFn = orig })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), recorded...)
	}
}

// 新账号每次分配独立 UUIDv4 并登记；已绑定设备复用且不重复登记；非法 guid 报错。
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

	reused, err := resolveAppstoreDevice(context.Background(), validGUID, validQimei, appstoreDialOptions{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if reused.GUID != validGUID || reused.Qimei36 != validQimei {
		t.Fatalf("reused = %+v", reused)
	}
	if got := registered(); len(got) != 2 {
		t.Fatalf("registered count = %d, want 2", len(got))
	}

	if _, err := resolveAppstoreDevice(context.Background(), validGUID, validQimei, appstoreDialOptions{}, true, false); err != nil {
		t.Fatal(err)
	}
	if got := registered(); len(got) != 3 || got[2] != validGUID {
		t.Fatalf("registered = %v, want 3rd entry %s", got, validGUID)
	}

	if _, err := resolveAppstoreDevice(context.Background(), "not-hex", "", appstoreDialOptions{}, true, false); err == nil {
		t.Fatal("expected error for malformed bound guid")
	}

	// offline 模式（测试）直接生成 guid 而不登记。
	before := len(registered())
	offlineDev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{}, true, true)
	if err != nil || !hex32RE.MatchString(offlineDev.GUID) {
		t.Fatalf("offline device = %+v, err=%v", offlineDev, err)
	}
	if len(registered()) != before {
		t.Fatal("offline mode must not register")
	}
}

type recordedRegisterFrame struct {
	GUID string  `json:"guid"`
	Type float64 `json:"type"`
}

// startMockSubscribeWSServer 启动一个本地 TLS WebSocket 服务，模拟 subscribe 设备网关。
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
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
				payload, err := readMaskedWSFrame(br)
				if err != nil {
					return
				}
				var msg recordedRegisterFrame
				if err := json.Unmarshal(payload, &msg); err != nil {
					return
				}
				mu.Lock()
				got = append(got, msg)
				mu.Unlock()
			}(conn)
		}
	}()

	return ln.Addr().String(), clientTLS, func() []recordedRegisterFrame {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRegisterFrame(nil), got...)
	}
}

func readMaskedWSFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	masked := header[1]&0x80 != 0
	length := int64(header[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return payload, nil
}

// 真实握手链路：向本地模拟网关发送 guid/type=2 心跳帧，并校验帧内容。
func TestAppstoreSubscribePingSendsHeartbeat(t *testing.T) {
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
	if !hex32RE.MatchString(dev.GUID) {
		t.Fatalf("guid = %q", dev.GUID)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got := frames()
		if len(got) == 1 && got[0].GUID == dev.GUID && got[0].Type == 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("subscribe frames = %+v, want one heartbeat for %s", frames(), dev.GUID)
}

// Client 分配设备时必须先登记，再以 guid 作为 OAuth state；已绑定设备复用。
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
	if dev.Qimei36 != "" {
		t.Fatalf("fresh device must not carry qimei36, got %q", dev.Qimei36)
	}

	// 已绑定设备：复用并补发登记，不生成新 guid。
	calls := stubAppstoreRegister(t)
	bound, err := c.resolveDevice(context.Background(), dev.GUID, strings.Repeat("ab", 18), true)
	if err != nil {
		t.Fatal(err)
	}
	if bound.GUID != dev.GUID || len(bound.Qimei36) != 36 {
		t.Fatalf("bound device = %+v", bound)
	}
	if got := calls(); len(got) != 1 || got[0] != dev.GUID {
		t.Fatalf("expected one re-registration of bound guid, got %v", got)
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
