package qbbrowser

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	PBProxyURL      = "https://pbprxpc.qq.com/"
	wxServant       = "trpc.mtt.wx_auth.wx_auth"
	clientUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Core/1.134.621.400 QQBrowser/22.4.7011.400"

	wireVarint = 0
	wireBytes  = 2
)

type AuthError struct {
	Operation   string
	Code        int32
	Reauthorize bool
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("QQBrowser %s rejected: code=%d", e.Operation, e.Code)
}

type AuthResult struct {
	Credentials Credentials
	ExpiresIn   int64
}

func ExchangeCode(ctx context.Context, client *http.Client, code string) (AuthResult, error) {
	if strings.TrimSpace(code) == "" || len(code) > 4096 {
		return AuthResult{}, errors.New("invalid QQBrowser authorization code")
	}
	body := pbBytes(nil, 2, pbBytes(nil, 1, []byte("qb")))
	body = pbBytes(body, 3, []byte(code))
	body = pbBytes(body, 4, []byte(HostAppID))
	return wxAuth(ctx, client, "WXAuth", body, Credentials{})
}

func Refresh(ctx context.Context, client *http.Client, c Credentials) (AuthResult, error) {
	if !c.CanRefresh() {
		return AuthResult{}, errors.New("QQBrowser WeChat refresh token is missing")
	}
	body := pbBytes(nil, 2, pbBytes(nil, 1, []byte("qb")))
	body = pbBytes(body, 3, []byte(c.WXRefreshToken))
	body = pbBytes(body, 4, []byte(HostAppID))
	body = pbBytes(body, 5, []byte(c.OpenID))
	return wxAuth(ctx, client, "RefreshToken", body, c)
}

func wxAuth(ctx context.Context, client *http.Client, method string, body []byte, previous Credentials) (AuthResult, error) {
	data, err := callPB(ctx, client, method, body)
	if err != nil {
		return AuthResult{}, err
	}
	msg, err := readPB(data)
	if err != nil {
		return AuthResult{}, errors.New("invalid QQBrowser authentication response")
	}
	header, ok := msg[1]
	if !ok || header.typ != wireBytes {
		return AuthResult{}, errors.New("QQBrowser authentication header missing")
	}
	h, err := readPB(header.b)
	if err != nil || !validTypes(h, map[int]int{1: wireVarint, 2: wireBytes}) {
		return AuthResult{}, errors.New("invalid QQBrowser authentication header")
	}
	if code := int32(h[1].n); code != 0 {
		reason := strings.ToLower(string(h[2].b))
		reauthorize := code == 40030 || code == 42002 || code == 42007 ||
			(strings.Contains(reason, "refresh_token") && (strings.Contains(reason, "invalid") || strings.Contains(reason, "expired")))
		return AuthResult{}, &AuthError{Operation: method, Code: code, Reauthorize: reauthorize}
	}
	if !validTypes(msg, map[int]int{2: wireBytes, 3: wireBytes, 4: wireBytes, 5: wireVarint, 6: wireBytes}) {
		return AuthResult{}, errors.New("invalid QQBrowser token fields")
	}
	c := previous
	if openID := string(msg[2].b); openID != "" {
		c.OpenID = openID
	}
	c.QBAccessToken = string(msg[4].b)
	if method == "WXAuth" {
		if f, ok := msg[7]; ok && f.typ != wireBytes {
			return AuthResult{}, errors.New("invalid QQBrowser identity fields")
		}
		c.UnionID = string(msg[7].b)
	}
	if token := string(msg[3].b); token != "" {
		c.WXRefreshToken = token
	}
	if c.OpenID == "" || c.QBAccessToken == "" || c.WXRefreshToken == "" || (previous.OpenID != "" && c.OpenID != previous.OpenID) {
		return AuthResult{}, errors.New("QQBrowser authentication identity or tokens missing/mismatched")
	}
	expires := msg[5].n
	if expires > 366*86400 {
		return AuthResult{}, errors.New("invalid QQBrowser token lifetime")
	}
	return AuthResult{Credentials: c, ExpiresIn: int64(expires)}, nil
}

func callPB(ctx context.Context, client *http.Client, method string, body []byte) ([]byte, error) {
	packet := pbVarint(nil, 1, 100)
	packet = pbBytes(packet, 2, []byte(wxServant))
	packet = pbBytes(packet, 3, []byte("/"+wxServant+"/"+method))
	packet = pbBytes(packet, 4, body)
	framed := make([]byte, 4, len(packet)+4)
	binary.BigEndian.PutUint32(framed, uint32(len(packet)+4))
	framed = append(framed, packet...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, PBProxyURL, bytes.NewReader(framed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", clientUserAgent)
	req.Header.Set("pb", "1")
	req.Header.Set("is_auth", "1")
	if client == nil {
		client = &http.Client{}
	}
	hc := *client
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("QQBrowser authentication transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("QQBrowser authentication HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1_000_001))
	if err != nil || len(raw) < 5 || len(raw) > 1_000_000 || int(binary.BigEndian.Uint32(raw[:4])) != len(raw) {
		return nil, errors.New("invalid QQBrowser PBProxy frame")
	}
	msg, err := readPB(raw[4:])
	if err != nil || !validTypes(msg, map[int]int{1: wireVarint, 2: wireBytes, 3: wireBytes, 4: wireBytes, 5: wireVarint, 7: wireVarint}) {
		return nil, errors.New("invalid QQBrowser PBProxy reply")
	}
	if string(msg[2].b) != wxServant || string(msg[3].b) != method || int32(msg[5].n) != 0 || int32(msg[7].n) != 0 || len(msg[4].b) == 0 {
		return nil, errors.New("QQBrowser PBProxy route or result mismatch")
	}
	return msg[4].b, nil
}

func appendUvarint(dst []byte, v uint64) []byte {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	return append(dst, buf[:n]...)
}

func pbVarint(dst []byte, field int, value uint64) []byte {
	dst = appendUvarint(dst, uint64(field)<<3|wireVarint)
	return appendUvarint(dst, value)
}

func pbBytes(dst []byte, field int, value []byte) []byte {
	dst = appendUvarint(dst, uint64(field)<<3|wireBytes)
	dst = appendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}

type pbField struct {
	typ int
	n   uint64
	b   []byte
}

func skipPBValue(wire int, raw []byte) (int, error) {
	switch wire {
	case 0:
		_, n := binary.Uvarint(raw)
		if n <= 0 {
			return 0, errors.New("invalid varint")
		}
		return n, nil
	case 1:
		if len(raw) < 8 {
			return 0, errors.New("truncated fixed64")
		}
		return 8, nil
	case 2:
		ln, n := binary.Uvarint(raw)
		if n <= 0 || ln > uint64(len(raw)-n) {
			return 0, errors.New("truncated bytes")
		}
		return n + int(ln), nil
	case 5:
		if len(raw) < 4 {
			return 0, errors.New("truncated fixed32")
		}
		return 4, nil
	default:
		return 0, errors.New("unsupported wire type")
	}
}

func readPB(raw []byte) (map[int]pbField, error) {
	fields := map[int]pbField{}
	for len(raw) > 0 {
		tag, n := binary.Uvarint(raw)
		if n <= 0 || tag>>3 == 0 {
			return nil, errors.New("invalid protobuf tag")
		}
		num := int(tag >> 3)
		typ := int(tag & 7)
		raw = raw[n:]
		if num <= 5 || num == 7 {
			if _, exists := fields[num]; exists {
				return nil, errors.New("duplicate protobuf field")
			}
		}
		f := pbField{typ: typ}
		switch typ {
		case wireBytes:
			ln, lnBytes := binary.Uvarint(raw)
			if lnBytes <= 0 || ln > uint64(len(raw)-lnBytes) {
				return nil, errors.New("invalid protobuf bytes")
			}
			raw = raw[lnBytes:]
			f.b = raw[:int(ln)]
			raw = raw[int(ln):]
		case wireVarint:
			val, vn := binary.Uvarint(raw)
			if vn <= 0 {
				return nil, errors.New("invalid protobuf varint")
			}
			f.n = val
			raw = raw[vn:]
		default:
			skipped, err := skipPBValue(typ, raw)
			if err != nil {
				return nil, err
			}
			raw = raw[skipped:]
		}
		fields[num] = f
	}
	return fields, nil
}

func validTypes(fields map[int]pbField, expected map[int]int) bool {
	for num, typ := range expected {
		if f, ok := fields[num]; ok && f.typ != typ {
			return false
		}
	}
	return true
}
