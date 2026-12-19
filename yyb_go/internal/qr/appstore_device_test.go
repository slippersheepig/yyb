package qr

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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

func newStubLink(guid, qimei36 string) *appstoreDeviceLink {
	return &appstoreDeviceLink{
		guid:    guid,
		qimei36: qimei36,
		opts:    appstoreDialOptions{Timeout: time.Second},
		cur:     &appstoreLinkConn{dead: make(chan struct{})},
		closed:  make(chan struct{}),
	}
}

// stubMintedQimei36 按 guid 派生一个 PC 型（第 25-28 位为 3000）的测试用 qimei36。
func stubMintedQimei36(guid string) string {
	sum := sha1.Sum([]byte("test-qimei:" + guid))
	h := hex.EncodeToString(sum[:18])
	return h[:24] + "3000" + h[28:]
}

// stubMint 用确定性 PC 型 qimei36 替换 snowflake 签发，避免测试访问外网。
func stubMint(t *testing.T) {
	t.Helper()
	origMint := mintPCQimei36Fn
	mintPCQimei36Fn = func(_ context.Context, guid string, _ *http.Client) (*appstoreMintedQimei, error) {
		return &appstoreMintedQimei{Qimei36: stubMintedQimei36(guid), GUID: guid}, nil
	}
	t.Cleanup(func() { mintPCQimei36Fn = origMint })
}

func stubAppstoreRegister(t *testing.T) func() []string {
	t.Helper()
	stubMint(t)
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

func TestAppstoreDeviceNormalizationAndResolve(t *testing.T) {
	const (
		validGUID    = "3fe3a92a0f5c32debd8dc2f8df1c2192"
		legacyQimei  = "40c13e04ccc4ffd286e095a9300015718618"
		validPCQimei = "40c13e04ccc4ffd286e095a9300015718600"
	)
	if !IsLegacySharedAppstoreQimei36(legacyQimei) || IsLegacySharedAppstoreQimei36(validPCQimei) {
		t.Fatal("legacy shared qimei36 detection failed")
	}
	if !IsPCAppstoreQimei36(validPCQimei) || IsPCAppstoreQimei36("40c13e04ccc4ffd286e095a93000110001234") {
		t.Fatal("PC-type qimei36 detection failed")
	}

	gotGUID, err := normalizeAppstoreGUID(" 3FE3A92A-0F5C-32DE-BD8D-C2F8DF1C2192 ")
	if err != nil || gotGUID != validGUID {
		t.Fatalf("normalizeAppstoreGUID() = %q, err=%v", gotGUID, err)
	}
	for _, bad := range []string{"", "zzzz", "0123", strings.Repeat("g", 32)} {
		if _, err := normalizeAppstoreGUID(bad); err == nil {
			t.Fatalf("expected error for malformed guid %q", bad)
		}
	}
	if q := normalizeAppstoreQimei36(strings.ToUpper(validPCQimei)); q != validPCQimei {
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
	if dev1.GUID[12] != '4' {
		t.Fatalf("guid %q is not UUIDv4 (version nibble = %q)", dev1.GUID, dev1.GUID[12])
	}
	for _, dev := range []appstoreDevice{dev1, dev2} {
		want := stubMintedQimei36(dev.GUID)
		if dev.Qimei36 != want || !IsPCAppstoreQimei36(dev.Qimei36) || dev.Link == nil || dev.Link.qimei36 != dev.Qimei36 {
			t.Fatalf("device = %+v, want per-account PC qimei36 %s bound to link", dev, want)
		}
		dev.Link.Close()
	}

	// 账号绑定了旧共享值：必须为原 guid 重新签发，不能继续复用。
	reused, err := resolveAppstoreDevice(context.Background(), validGUID, legacyQimei, appstoreDialOptions{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if reused.GUID != validGUID || reused.Qimei36 != stubMintedQimei36(validGUID) || IsLegacySharedAppstoreQimei36(reused.Qimei36) || reused.Link != nil {
		t.Fatalf("reused = %+v", reused)
	}
	if got := registered(); len(got) != 2 {
		t.Fatalf("registered count = %d, want 2", len(got))
	}

	// 账号绑定了合法 PC 型值：原样复用，不触发签发。
	kept, err := resolveAppstoreDevice(context.Background(), validGUID, validPCQimei, appstoreDialOptions{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Qimei36 != validPCQimei || kept.Link != nil {
		t.Fatalf("kept = %+v", kept)
	}

	rereg, err := resolveAppstoreDevice(context.Background(), validGUID, validPCQimei, appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := registered(); len(got) != 3 || got[2] != validGUID {
		t.Fatalf("registered = %v, want 3rd entry %s", got, validGUID)
	}
	if rereg.Link == nil || rereg.Link.qimei36 != validPCQimei {
		t.Fatal("bound device must be re-registered as an online link with its bound qimei36")
	}
	rereg.Link.Close()

	// 非 PC 型绑定值同样触发重新签发。
	noQimei, err := resolveAppstoreDevice(context.Background(), validGUID, "0123456789abcdef0123456789abcdef1000", appstoreDialOptions{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if noQimei.Qimei36 != stubMintedQimei36(validGUID) {
		t.Fatalf("qimei36 = %q, want minted %q", noQimei.Qimei36, stubMintedQimei36(validGUID))
	}
	noQimei.Link.Close()

	if _, err := resolveAppstoreDevice(context.Background(), "not-hex", "", appstoreDialOptions{}, true, false); err == nil {
		t.Fatal("expected error for malformed bound guid")
	}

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

func TestAppstoreSubscribeLinkRegistersAndStaysOpen(t *testing.T) {
	addr, clientTLS, frames := startMockSubscribeWSServer(t)

	origURL := appstoreSubscribeURLVar
	appstoreSubscribeURLVar = "wss://" + addr + "/pcyyb/subscribe"
	t.Cleanup(func() { appstoreSubscribeURLVar = origURL })
	origTLS := appstoreSubscribeTLSConfig
	appstoreSubscribeTLSConfig = clientTLS
	t.Cleanup(func() { appstoreSubscribeTLSConfig = origTLS })
	stubMint(t)

	dev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{Timeout: 5 * time.Second}, true, false)
	if err != nil {
		t.Fatalf("resolveAppstoreDevice() error = %v", err)
	}
	if !hex32RE.MatchString(dev.GUID) || !hex36RE.MatchString(dev.Qimei36) {
		t.Fatalf("device identity = %+v", dev)
	}
	t.Cleanup(dev.Link.Close)

	got := waitForFrames(t, frames, 2)
	if got[0].GUID != dev.GUID || got[0].Type != 1 || got[0].Qimei36 != dev.Qimei36 {
		t.Fatalf("subscribe frame = %+v, want guid=%s type=1 qimei36=%s", got[0], dev.GUID, dev.Qimei36)
	}
	if got[1].GUID != dev.GUID || got[1].Type != 5 {
		t.Fatalf("attribute frame = %+v, want guid=%s type=5", got[1], dev.GUID)
	}
	if dev.Qimei36 != stubMintedQimei36(dev.GUID) || !IsPCAppstoreQimei36(dev.Qimei36) {
		t.Fatalf("qimei36 = %q, want per-account PC-type minted value", dev.Qimei36)
	}

	time.Sleep(300 * time.Millisecond)
	if !dev.Link.Alive() {
		t.Fatalf("subscribe link must stay open after registration, err=%v", dev.Link.Err())
	}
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

func TestAppstoreLinkEnsureReconnects(t *testing.T) {
	addr, clientTLS, frames := startMockSubscribeWSServer(t)

	origURL := appstoreSubscribeURLVar
	appstoreSubscribeURLVar = "wss://" + addr + "/pcyyb/subscribe"
	t.Cleanup(func() { appstoreSubscribeURLVar = origURL })
	origTLS := appstoreSubscribeTLSConfig
	appstoreSubscribeTLSConfig = clientTLS
	t.Cleanup(func() { appstoreSubscribeTLSConfig = origTLS })
	stubMint(t)

	dev, err := resolveAppstoreDevice(context.Background(), "", "", appstoreDialOptions{Timeout: 5 * time.Second}, true, false)
	if err != nil {
		t.Fatalf("resolveAppstoreDevice() error = %v", err)
	}
	t.Cleanup(dev.Link.Close)
	waitForFrames(t, frames, 2)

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

	calls := stubAppstoreRegister(t)
	bound, err := c.resolveDevice(context.Background(), dev.GUID, strings.Repeat("ab", 18), true)
	if err != nil {
		t.Fatal(err)
	}
	if bound.GUID != dev.GUID || bound.Qimei36 != stubMintedQimei36(dev.GUID) || bound.Link == nil {
		t.Fatalf("bound device = %+v", bound)
	}
	if got := calls(); len(got) != 1 || got[0] != dev.GUID {
		t.Fatalf("expected one re-registration of bound guid, got %v", got)
	}
	bound.Link.Close()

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
