// Package pcmgr implements the Tencent PC Manager (腾讯电脑管家) WeChat OAuth code
// exchange (jprx.m.qq.com) and native RSA/AES-GCM WMPF login_buffer & key-renewal
// RPCs (conna.gj.qq.com, commands 395 / 20138 / 20042).
//
// Unlike Appstore (pcyyb_oauth), PCMgr does not traverse yybadaccess.3g.qq.com
// and uses pure Go stdlib wire helpers so zero external protobuf modules are required.
package pcmgr

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// HostAppID is the WeChat open-platform AppID for Tencent PC Manager's WMPF runtime.
	HostAppID = "wx5cd60c5d4817a188"

	exchangeEndpoint = "https://jprx.m.qq.com/data/3078/forward"
	nativeEndpoint   = "http://conna.gj.qq.com/"
	nativePublicKey  = "MIGJAoGBAL6yyUhfCwUl37nvZ1Y3wqLxdIeuM1HegcWfoyWW9TJ3PF/Y8VSgdyuJjsN14F608TG5SlGagfT+i3j7JMqKI/Bq6F+nMISkgvMtrQ5NDsbGwerhop1R3MRxIjkNW4ZBtkElF3QbR41K1vpXRtl1goTbL1YTEm75EHNlFoDBIverAgMBAAE="

	wireVarint = 0
	wireBytes  = 2
)

// Credentials stores the long-lived (~30 days) PC Manager login key and identity
// issued after exchanging a WeChat OAuth code.
type Credentials struct {
	AccountID     int64  `json:"account_id"`
	LoginKey      string `json:"loginkey"`
	ClientGUID    string `json:"client_guid"`
	OpenID        string `json:"openid"`
	UnionID       string `json:"unionid"`
	Nickname      string `json:"nickname"`
	Avatar        string `json:"avatar"`
	RenewedAt     int64  `json:"renewed_at"`
	RenewInterval int64  `json:"next_renew_len"`
	RepeatedShort bool   `json:"repeated_short,omitempty"`
}

func (c Credentials) Validate() error {
	g, err := hex.DecodeString(c.ClientGUID)
	if c.AccountID <= 0 || len(c.LoginKey) < 1 || len(c.LoginKey) > 1024 || err != nil || len(g) != 16 || c.ClientGUID != strings.ToLower(c.ClientGUID) {
		return errors.New("invalid PCMgr credentials")
	}
	return nil
}

func (c Credentials) shortInterval() bool {
	return c.RenewInterval > 0 && c.RenewInterval < 15*86400
}

// NextRenewAt computes the next scheduled key-rotation timestamp following the
// official client's half-interval policy (defaulting to daily check if unknown).
// This is a local schedule, not evidence of the key's actual lifetime.
func (c Credentials) NextRenewAt() int64 {
	base := c.RenewedAt
	if base <= 0 {
		base = time.Now().Unix()
	}
	switch {
	case c.RenewInterval <= 0:
		return base + 86400
	case !c.shortInterval():
		return base + c.RenewInterval/2
	case !c.RepeatedShort:
		return base + 60
	default:
		// A further short response must not cause a rotation on every tick.
		delay := c.RenewInterval / 2
		if delay < 300 {
			delay = 300
		}
		return base + delay
	}
}

func (c Credentials) Identity() string {
	return "pcmgr:" + strconv.FormatInt(c.AccountID, 10)
}

// BufferRejectedError reports a non-zero business status from command 20138.
// Freshly exchanged PCMgr keys can briefly return a non-zero code (e.g. code=6)
// for 1-3 seconds right after code exchange, so callers may safely retry 20138.
type BufferRejectedError struct {
	Code int32
}

func (e *BufferRejectedError) Error() string {
	return fmt.Sprintf("PCMgr GetLoginBuffer rejected: code=%d", e.Code)
}

// RPCError reports an outer or business rejection from native command 20042 / 20138.
type RPCError struct {
	Command uint16
	Code    int32
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("PCMgr command %d rejected: code=%d", e.Command, e.Code)
}

// ExchangeCode exchanges a single-use WeChat OAuth code (from wx5cd60c5d4817a188)
// for PC Manager credentials via jprx.m.qq.com/data/3078/forward.
func ExchangeCode(ctx context.Context, client *http.Client, code, guid string) (Credentials, error) {
	if strings.TrimSpace(code) == "" {
		return Credentials{}, errors.New("PCMgr authorize code missing")
	}
	if client == nil {
		client = http.DefaultClient
	}
	guid = strings.ToLower(strings.TrimSpace(guid))
	body, err := json.Marshal(map[string]any{
		"req": map[string]any{
			"platType":     3,
			"loginAccType": 32,
			"authCode":     code,
			"clientGuid":   guid,
		},
	})
	if err != nil {
		return Credentials{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, exchangeEndpoint, bytes.NewReader(body))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, errors.New("电脑管家授权换票网络请求失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("电脑管家授权换票返回 HTTP %d", resp.StatusCode)
	}
	var result struct {
		Ret  *int `json:"ret"`
		Data struct {
			Resp struct {
				RetCode     *int            `json:"retCode"`
				AccountID   json.Number     `json:"accountId"`
				LoginKey    string          `json:"loginkey"`
				RenewalTime json.Number     `json:"renewalTime"`
				WXScope     json.RawMessage `json:"wxscope"`
				ThirdParty  struct {
					BindAccount string `json:"bindAccount"`
					UnionID     string `json:"unionId"`
					Nickname    string `json:"nickName"`
					Avatar      string `json:"headUrl"`
				} `json:"thirdPartyAccInfo"`
			} `json:"resp"`
		} `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1_000_001))
	decoder.UseNumber()
	if err := decoder.Decode(&result); err != nil {
		return Credentials{}, errors.New("invalid PCMgr code exchange response")
	}
	v := result.Data.Resp
	if result.Ret == nil || v.RetCode == nil {
		return Credentials{}, errors.New("PCMgr code exchange missing result")
	}
	if *result.Ret != 0 || *v.RetCode != 0 {
		return Credentials{}, fmt.Errorf("PCMgr code exchange rejected: gateway=%d business=%d", *result.Ret, *v.RetCode)
	}
	var scopeText string
	_ = json.Unmarshal(v.WXScope, &scopeText)
	var scopes []string
	_ = json.Unmarshal(v.WXScope, &scopes)
	if scopeText != "" {
		scopes = strings.Split(scopeText, ",")
	}
	allowed := false
	for _, s := range scopes {
		if strings.TrimSpace(s) == "snsapi_runtime_pcsdk" {
			allowed = true
			break
		}
	}
	if !allowed {
		return Credentials{}, errors.New("PCMgr authorization missing snsapi_runtime_pcsdk scope")
	}
	id, err := v.AccountID.Int64()
	if err != nil || id <= 0 {
		return Credentials{}, errors.New("invalid PCMgr account identity")
	}
	interval, _ := v.RenewalTime.Int64()
	if interval < 0 || interval > 365*86400 {
		interval = 0
	}
	creds := Credentials{
		AccountID:     id,
		LoginKey:      v.LoginKey,
		ClientGUID:    guid,
		OpenID:        strings.TrimSpace(v.ThirdParty.BindAccount),
		UnionID:       strings.TrimSpace(v.ThirdParty.UnionID),
		Nickname:      strings.TrimSpace(v.ThirdParty.Nickname),
		Avatar:        strings.TrimSpace(v.ThirdParty.Avatar),
		RenewedAt:     time.Now().Unix(),
		RenewInterval: interval,
	}
	if err := creds.Validate(); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

// FetchBuffer requests a WMPF login_buffer via native PCMgr command 20138.
func FetchBuffer(ctx context.Context, client *http.Client, creds Credentials) (string, error) {
	if err := creds.Validate(); err != nil {
		return "", err
	}
	guid, _ := hex.DecodeString(creds.ClientGUID)
	req := PBInt(nil, 1, uint64(creds.AccountID))
	req = PBBytes(req, 2, []byte(creds.LoginKey))
	req = PBBytes(req, 3, []byte(creds.ClientGUID))
	raw, err := Call(ctx, client, 20138, guid, req)
	if err != nil {
		return "", err
	}
	buffer, err := ParseBufferResponse(raw)
	if err != nil {
		return "", err
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(buffer)
	if err != nil {
		return "", errors.New("invalid PCMgr ticket encoding")
	}
	fields, err := parsePB(decoded)
	if err != nil || len(fields[1].b) == 0 || len(fields[2].b) == 0 || string(fields[3].b) != HostAppID {
		return "", errors.New("PCMgr ticket provider mismatch")
	}
	return buffer, nil
}

// Renew rotates the PC Manager LoginKey via native command 20042.
func Renew(ctx context.Context, client *http.Client, creds Credentials) (Credentials, error) {
	if err := creds.Validate(); err != nil {
		return Credentials{}, err
	}
	guid, _ := hex.DecodeString(creds.ClientGUID)
	req := PBInt(nil, 1, 2)
	req = PBInt(req, 2, uint64(creds.AccountID))
	req = PBBytes(req, 3, []byte(creds.LoginKey))
	req = PBBytes(req, 4, []byte(creds.ClientGUID))
	raw, err := Call(ctx, client, 20042, guid, req)
	if err != nil {
		return Credentials{}, err
	}
	return parseRenew(raw, creds, time.Now().Unix())
}

func parseRenew(raw []byte, creds Credentials, now int64) (Credentials, error) {
	v, err := parsePB(raw)
	if err != nil {
		return Credentials{}, err
	}
	if v[1].n != 0 {
		return Credentials{}, &RPCError{Command: 20042, Code: int32(v[1].n)}
	}
	if v[2].n != 2 || v[3].n != uint64(creds.AccountID) || v[4].wire != wireBytes || v[5].n < 1 || v[5].n > 0x7fffffff {
		return Credentials{}, errors.New("PCMgr renewal identity or interval mismatch")
	}
	creds.LoginKey = string(v[4].b)
	wasShort := creds.shortInterval()
	creds.RenewInterval = int64(v[5].n)
	creds.RepeatedShort = wasShort && creds.shortInterval()
	creds.RenewedAt = now
	return creds, creds.Validate()
}

// ParseBufferResponse decodes the native command 20138 business response.
// Proto3 omits result=0; field 1 is int32 status code and field 3 is base64 login_buffer.
func ParseBufferResponse(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 2_000_000 {
		return "", fmt.Errorf("invalid PCMgr response size")
	}
	var code int32
	var buffer string
	seen := map[uint64]bool{}
	for len(raw) > 0 {
		num, typ, n := consumeTag(raw)
		if n < 0 {
			return "", fmt.Errorf("malformed PCMgr response tag")
		}
		raw = raw[n:]
		if num <= 5 {
			if seen[num] || (num == 1 && typ != wireVarint) || (num != 1 && typ != wireBytes) {
				return "", fmt.Errorf("invalid PCMgr response field")
			}
			seen[num] = true
		}
		switch {
		case num == 1:
			v, vn := consumeVarint(raw)
			if vn < 0 {
				return "", fmt.Errorf("malformed PCMgr result")
			}
			if v != uint64(int64(int32(v))) {
				return "", fmt.Errorf("PCMgr result outside int32 range")
			}
			code, raw = int32(v), raw[vn:]
		case num == 3:
			v, bn := consumeBytes(raw)
			if bn < 0 {
				return "", fmt.Errorf("malformed PCMgr buffer")
			}
			buffer, raw = string(v), raw[bn:]
		default:
			sn := skipFieldValue(typ, raw)
			if sn < 0 {
				return "", fmt.Errorf("malformed PCMgr response value")
			}
			raw = raw[sn:]
		}
	}
	if code != 0 {
		return "", &BufferRejectedError{Code: code}
	}
	if buffer == "" {
		return "", fmt.Errorf("PCMgr response has no login buffer")
	}
	return buffer, nil
}

// ── Native RSA + AES-GCM Transport (conna.gj.qq.com) ──

func PBInt(dst []byte, fieldNum uint64, v uint64) []byte {
	dst = appendVarint(dst, (fieldNum<<3)|wireVarint)
	return appendVarint(dst, v)
}

func PBBytes(dst []byte, fieldNum uint64, v []byte) []byte {
	dst = appendVarint(dst, (fieldNum<<3)|wireBytes)
	dst = appendVarint(dst, uint64(len(v)))
	return append(dst, v...)
}

type pbValue struct {
	wire int
	n    uint64
	b    []byte
}

func parsePB(raw []byte) (map[uint64]pbValue, error) {
	values := map[uint64]pbValue{}
	for len(raw) > 0 {
		num, typ, k := consumeTag(raw)
		if k < 0 || num == 0 {
			return nil, errors.New("invalid PCMgr protobuf tag")
		}
		raw = raw[k:]
		if _, dup := values[num]; dup {
			return nil, errors.New("duplicate PCMgr protobuf field")
		}
		v := pbValue{wire: typ}
		switch typ {
		case wireVarint:
			v.n, k = consumeVarint(raw)
		case wireBytes:
			v.b, k = consumeBytes(raw)
		default:
			return nil, errors.New("invalid PCMgr protobuf wire type")
		}
		if k < 0 {
			return nil, errors.New("truncated PCMgr protobuf")
		}
		raw = raw[k:]
		values[num] = v
	}
	return values, nil
}

func packetHeader(cmd uint16, seq uint32, size int) []byte {
	b := make([]byte, 56)
	binary.BigEndian.PutUint16(b, 11)
	binary.BigEndian.PutUint16(b[2:], cmd)
	binary.BigEndian.PutUint16(b[4:], 56)
	binary.BigEndian.PutUint16(b[6:], 0x5200)
	binary.BigEndian.PutUint32(b[8:], uint32(size))
	binary.BigEndian.PutUint32(b[12:], seq)
	binary.BigEndian.PutUint16(b[40:], 1)
	return b
}

func readPacket(raw []byte, cmd uint16, seq uint32) ([]byte, error) {
	if len(raw) < 56 || len(raw) > 2_000_000 ||
		binary.BigEndian.Uint16(raw) != 11 ||
		binary.BigEndian.Uint16(raw[2:]) != cmd ||
		binary.BigEndian.Uint16(raw[4:]) != 56 ||
		binary.BigEndian.Uint32(raw[8:]) != uint32(len(raw)) ||
		binary.BigEndian.Uint32(raw[12:]) != seq {
		return nil, errors.New("PCMgr envelope mismatch")
	}
	return raw[56:], nil
}

func nonceFor(iv []byte, seq uint32, response bool) []byte {
	n := append([]byte(nil), iv...)
	offset := 0
	if response {
		offset = 4
	}
	binary.LittleEndian.PutUint32(n[offset:], binary.LittleEndian.Uint32(n[offset:])+seq)
	return n
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("invalid PCMgr session key")
	}
	return cipher.NewGCM(b)
}

func decryptPacket(raw, key, iv []byte, cmd uint16, seq uint32) ([]byte, error) {
	body, err := readPacket(raw, cmd, seq)
	if err != nil {
		return nil, err
	}
	gcm, err := gcmFor(key)
	if err != nil {
		return nil, err
	}
	cipherWithTag := append(append([]byte(nil), body...), raw[24:40]...)
	plain, err := gcm.Open(nil, nonceFor(iv, seq, true), cipherWithTag, nil)
	if err != nil || len(plain) < 64 ||
		binary.BigEndian.Uint16(plain) != 11 ||
		binary.BigEndian.Uint16(plain[2:]) != cmd ||
		binary.BigEndian.Uint32(plain[4:]) != seq ||
		(binary.BigEndian.Uint32(plain[8:]) != uint32(len(plain)) && !(cmd == 395 && binary.BigEndian.Uint32(plain[8:]) == 64)) {
		return nil, errors.New("PCMgr authenticated response invalid")
	}
	return plain[64:], nil
}

func appendKVBlob(b []byte, tag byte, v []byte) []byte {
	b = append(b, tag, 14, 1)
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

type kvValue struct {
	kind byte
	b    []byte
}

func parseKV(raw []byte) (map[string]kvValue, error) {
	if len(raw) < 4 {
		return nil, errors.New("truncated PCMgr bootstrap")
	}
	count := binary.BigEndian.Uint32(raw)
	raw = raw[4:]
	if count > 64 {
		return nil, errors.New("oversized PCMgr bootstrap")
	}
	widths := []int{0, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 20, -1, -1, -1, -1, 4, -1, 0}
	values := map[string]kvValue{}
	for i := uint32(0); i < count; i++ {
		if len(raw) < 2 {
			return nil, errors.New("truncated PCMgr bootstrap key")
		}
		size := int(binary.BigEndian.Uint16(raw))
		raw = raw[2:]
		if size < 1 || size > 128 || len(raw) < size+2 {
			return nil, errors.New("invalid PCMgr bootstrap key")
		}
		name := string(bytes.TrimSuffix(raw[:size], []byte{0}))
		raw = raw[size:]
		kind := raw[0]
		raw = raw[2:]
		if int(kind) >= len(widths) {
			return nil, errors.New("invalid PCMgr bootstrap type")
		}
		length := widths[kind]
		if length <= 0 {
			if len(raw) < 4 {
				return nil, errors.New("truncated PCMgr bootstrap length")
			}
			encodedLength := binary.BigEndian.Uint32(raw)
			raw = raw[4:]
			if uint64(encodedLength) > uint64(len(raw)) {
				return nil, errors.New("truncated PCMgr bootstrap value")
			}
			length = int(encodedLength)
		}
		if length > len(raw) {
			return nil, errors.New("truncated PCMgr bootstrap value")
		}
		if _, dup := values[name]; dup {
			return nil, errors.New("duplicate PCMgr bootstrap key")
		}
		values[name] = kvValue{kind: kind, b: raw[:length]}
		raw = raw[length:]
	}
	if len(raw) != 0 {
		return nil, errors.New("trailing PCMgr bootstrap data")
	}
	return values, nil
}

func exchangePacket(ctx context.Context, client *http.Client, packet []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, nativeEndpoint, bytes.NewReader(packet))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	hc := *client
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("PCMgr redirect refused")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("PCMgr transport: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PCMgr transport HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2_000_001))
	if err != nil {
		return nil, err
	}
	if len(raw) > 2_000_000 {
		return nil, errors.New("PCMgr response too large")
	}
	return raw, nil
}

// Call executes one native PC Manager RPC (command 20138 or 20042) over conna.gj.qq.com.
func Call(ctx context.Context, client *http.Client, cmd uint16, guid, request []byte) ([]byte, error) {
	if (cmd != 20042 && cmd != 20138) || len(guid) != 16 || len(request) > 1_000_000 {
		return nil, errors.New("invalid PCMgr call")
	}
	if client == nil {
		client = http.DefaultClient
	}
	seed := make([]byte, 48)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	key, iv := seed[:16], seed[16:28]
	seq := binary.LittleEndian.Uint32(seed[28:32]) & 0x7ffffffe

	auth := binary.BigEndian.AppendUint32(nil, 5)
	auth = appendKVBlob(auth, 1, key)
	auth = appendKVBlob(auth, 2, iv)
	auth = append(auth, 3, 6, 1)
	auth = binary.LittleEndian.AppendUint32(auth, seq)
	auth = append(auth, 4, 8, 1)
	auth = append(auth, make([]byte, 8)...)
	auth = appendKVBlob(auth, 5, guid)

	der, err := base64.StdEncoding.DecodeString(nativePublicKey)
	if err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKCS1PublicKey(der)
	if err != nil {
		return nil, err
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pub, auth)
	if err != nil {
		return nil, err
	}
	raw, err := exchangePacket(ctx, client, append(packetHeader(395, seq, 56+len(encrypted)), encrypted...))
	if err != nil {
		return nil, err
	}
	plain, err := decryptPacket(raw, key, iv, 395, seq)
	if err != nil {
		return nil, err
	}
	kv, err := parseKV(plain)
	if err != nil {
		return nil, err
	}
	if v := kv["ret"]; len(v.b) != 4 || binary.LittleEndian.Uint32(v.b) != 0 {
		return nil, errors.New("PCMgr bootstrap rejected")
	}
	key, iv = kv["session_key"].b, kv["session_aes_iv"].b
	sid := kv["session_id"].b
	if len(key) != 16 || len(iv) != 12 || len(sid) != 8 {
		return nil, errors.New("PCMgr bootstrap missing session")
	}

	seq++
	head := PBBytes(nil, 1, guid)
	head = PBBytes(head, 2, nil)
	head = PBBytes(head, 3, []byte("thisisjustatestaccount"))
	body := PBInt(nil, 1, uint64(seq))
	body = PBInt(body, 2, uint64(cmd))
	body = PBBytes(body, 3, head)
	body = PBBytes(body, 4, request)

	inner := make([]byte, 64)
	binary.BigEndian.PutUint16(inner, 11)
	binary.BigEndian.PutUint16(inner[2:], cmd)
	binary.BigEndian.PutUint32(inner[4:], seq)
	binary.BigEndian.PutUint32(inner[8:], uint32(64+len(body)))
	binary.BigEndian.PutUint32(inner[12:], 2010)
	binary.BigEndian.PutUint32(inner[36:], seq)
	binary.BigEndian.PutUint32(inner[40:], 30865)
	binary.BigEndian.PutUint16(inner[60:], 1)

	gcm, err := gcmFor(key)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonceFor(iv, seq, false), append(inner, body...), nil)
	outer := packetHeader(cmd, seq, 56+len(sealed)-16)
	copy(outer[16:24], sid)
	copy(outer[24:40], sealed[len(sealed)-16:])
	raw, err = exchangePacket(ctx, client, append(outer, sealed[:len(sealed)-16]...))
	if err != nil {
		return nil, err
	}
	plain, err = decryptPacket(raw, key, iv, cmd, seq)
	if err != nil {
		return nil, err
	}
	envelope, err := parsePB(plain)
	if err != nil {
		return nil, err
	}
	if envelope[2].n != uint64(cmd) || envelope[3].wire != wireBytes {
		return nil, errors.New("PCMgr response command mismatch")
	}
	response, err := parsePB(envelope[3].b)
	if err != nil {
		return nil, err
	}
	if response[1].n != uint64(seq) {
		return nil, errors.New("PCMgr response sequence mismatch")
	}
	for _, n := range []uint64{2, 3} {
		if response[n].n != 0 {
			return nil, &RPCError{Command: cmd, Code: int32(response[n].n)}
		}
	}
	if response[4].wire != wireBytes || len(response[4].b) == 0 {
		return nil, errors.New("PCMgr response missing business data")
	}
	return response[4].b, nil
}

// ── Minimal Protobuf Wire Helpers (Stdlib Only) ──

func appendVarint(dst []byte, v uint64) []byte {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	return append(dst, buf[:n]...)
}

func consumeVarint(b []byte) (uint64, int) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, -1
	}
	return v, n
}

func consumeTag(b []byte) (uint64, int, int) {
	v, n := consumeVarint(b)
	if n < 0 || v>>3 == 0 {
		return 0, 0, -1
	}
	return v >> 3, int(v & 7), n
}

func consumeBytes(b []byte) ([]byte, int) {
	size, n := consumeVarint(b)
	if n < 0 || size > uint64(len(b)-n) {
		return nil, -1
	}
	end := n + int(size)
	return b[n:end], end
}

func skipFieldValue(wire int, b []byte) int {
	switch wire {
	case 0: // varint
		_, n := consumeVarint(b)
		return n
	case 1: // fixed64
		if len(b) < 8 {
			return -1
		}
		return 8
	case 2: // bytes
		_, n := consumeBytes(b)
		return n
	case 5: // fixed32
		if len(b) < 4 {
			return -1
		}
		return 4
	default:
		return -1
	}
}
