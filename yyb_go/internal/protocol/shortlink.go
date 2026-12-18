package protocol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"time"
)

// ShortlinkRejectedError indicates an authenticated MMTLS ShortLink response
// whose wpkg header reported an explicit non-zero transport or application code
// (for example, shortlink_application code=-14).
type ShortlinkRejectedError struct {
	Stage string
	Code  int64
}

func (e *ShortlinkRejectedError) Error() string {
	return fmt.Sprintf("shortlink_%s rejected: code=%d", e.Stage, e.Code)
}

// ShortlinkUnsentError marks a failure that happened before the request bytes
// were written to any ShortLink target (DNS/TCP/proxy dial failure or a local
// build error). Nothing reached WeChat, so the caller may still retry the
// operation on another egress or after a session repair.
// Backport of the upstream distinction between dial failures and post-send
// failures (v0.3.1 "H5 隐式重放" / v0.3.13).
type ShortlinkUnsentError struct{ Cause error }

func (e *ShortlinkUnsentError) Error() string { return e.Cause.Error() }
func (e *ShortlinkUnsentError) Unwrap() error { return e.Cause }

var (
	type8Prefix = []byte{0x00, 0x00, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x12}
	earlyAlert  = []byte{0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x01}
)

func build0RTTRequest(entry pskEntry, envelope []byte) ([]byte, []byte, []byte, []byte, error) {
	psk, err := hex.DecodeString(entry.PreSharedKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ticket, err := hex.DecodeString(entry.TicketEntry)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	randomBytes := make([]byte, 32)
	if _, err = rand.Read(randomBytes); err != nil {
		return nil, nil, nil, nil, err
	}
	ts := uint32(time.Now().Unix())
	pskCH, err := buildPSKClientHello(randomBytes, ts, ticket)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hEarly := sha256.Sum256(pskCH)
	ek := derivePSKOneWayKeys(psk, labelEarlyKeys, hEarly[:])
	type8 := append([]byte(nil), type8Prefix...)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], ts)
	type8 = append(type8, tmp[:]...)

	body := []byte{}
	r0, _ := buildRecord(ctPSKHandshake, pskCH)
	body = append(body, r0...)
	ct1, err := encryptRecordPayload(ek.Key, ek.IV, 1, ctPSKHandshake, type8)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	r1, _ := buildRecord(ctPSKHandshake, ct1)
	body = append(body, r1...)
	ct2, err := encryptRecordPayload(ek.Key, ek.IV, 2, ctAppData, envelope)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	r2, _ := buildRecord(ctAppData, ct2)
	body = append(body, r2...)
	ct3, err := encryptRecordPayload(ek.Key, ek.IV, 3, ctAlert, earlyAlert)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	r3, _ := buildRecord(ctAlert, ct3)
	body = append(body, r3...)
	return body, psk, pskCH, type8, nil
}

func httpPost(path, host string, body []byte) []byte {
	head := fmt.Sprintf("POST %s HTTP/1.0\r\nAccept: */*\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\nHost: %s\r\nUpgrade: mmtls\r\nUser-Agent: MicroMessenger Client\r\nX-Online-Host: %s\r\n\r\n", path, len(body), host, host)
	return append([]byte(head), body...)
}

func send0RTT(ctx context.Context, targets []Target, entry pskEntry, recvKey, envelope []byte, timeout time.Duration, tcpProxy string, fallbackDirect bool) ([]byte, []byte, error) {
	var last error
	// sent records whether the envelope was written to at least one target.
	// Once it was, WeChat may have processed the request (an H5 OAuth
	// confirmation can issue a one-time code), so the final error must NOT
	// be classified as "unsent" even if the last target failed before dialing.
	sent := false
	for _, t := range targets {
		code, resp, err := send0RTTRaw(ctx, t, entry, recvKey, envelope, timeout, tcpProxy, fallbackDirect)
		if err == nil && (len(code) > 0 || len(resp) > 0) {
			return code, resp, nil
		}
		if err != nil {
			var slRej *ShortlinkRejectedError
			if errors.As(err, &slRej) {
				// Authenticated ShortLink rejection (e.g. -14) must not be replayed across nodes.
				return nil, nil, err
			}
			var unsent *ShortlinkUnsentError
			if !errors.As(err, &unsent) {
				sent = true
			}
			last = err
		} else {
			sent = true
			last = fmt.Errorf("ShortLink response did not contain application data")
		}
	}
	if last == nil {
		last = fmt.Errorf("no ShortLink targets")
	}
	if sent {
		return nil, nil, fmt.Errorf("all ShortLink targets failed; last error: %w", last)
	}
	return nil, nil, &ShortlinkUnsentError{Cause: fmt.Errorf("all ShortLink targets failed before sending; last error: %w", last)}
}

func send0RTTRaw(ctx context.Context, target Target, entry pskEntry, recvKey, envelope []byte, timeout time.Duration, tcpProxy string, fallbackDirect bool) ([]byte, []byte, error) {
	body, psk, pskCH, type8, err := build0RTTRequest(entry, envelope)
	if err != nil {
		return nil, nil, err
	}
	path := fmt.Sprintf("/mmtls/%08x", uint32(time.Now().Unix()))
	req := httpPost(path, "shortcloud.weixin.com", body)
	conn, err := dialTCP(ctx, target.IP, target.Port, timeout, tcpProxy, fallbackDirect)
	if err != nil {
		return nil, nil, &ShortlinkUnsentError{Cause: err}
	}
	defer conn.Close()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if _, err = conn.Write(req); err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		return nil, nil, err
	}
	head, responseBody := splitHTTP(raw)
	if len(responseBody) == 0 {
		log.Printf("[0RTT] ShortLink 响应体为空: head=%s", head)
		return nil, nil, fmt.Errorf("empty ShortLink response")
	}
	return parse0RTTResponse(responseBody, psk, pskCH, type8, recvKey)
}

func parse0RTTResponse(rbody, psk, pskCH, type8, recvKey []byte) ([]byte, []byte, error) {
	recs, _ := parseRecords(rbody)
	var sh []byte
	var encHS [][]byte
	var allAppData [][]byte

	for _, r := range recs {
		if r.ContentType == ctHandshake {
			if sh == nil {
				sh = r.Payload
			}
			encHS = append(encHS, r.Payload)
		}
		if r.ContentType == ctAppData {
			allAppData = append(allAppData, r.Payload)
		}
	}

	if sh == nil || len(allAppData) == 0 {
		return nil, nil, fmt.Errorf("response missing ServerHello/AppData (recs=%d, sh=%v, appdata=%d)", len(recs), sh != nil, len(allAppData))
	}

	candidates := [][]byte{
		bytes.Join([][]byte{pskCH, sh}, nil),
		bytes.Join([][]byte{pskCH, type8, sh}, nil),
		bytes.Join([][]byte{pskCH, sh, type8}, nil),
	}
	if len(encHS) > 1 {
		var joinedHS []byte
		for _, h := range encHS {
			joinedHS = append(joinedHS, h...)
		}
		candidates = append(candidates,
			bytes.Join([][]byte{pskCH, joinedHS}, nil),
			bytes.Join([][]byte{pskCH, type8, joinedHS}, nil),
			bytes.Join([][]byte{pskCH, joinedHS, type8}, nil),
		)
	}

	labels := [][]byte{
		labelHandshakeKeys,
		labelAppDataKeys,
		labelEarlyKeys,
	}

	seqs := []uint64{2, 1, 0, 3, 4, 5, 6, 7}

	var rejectedErr error
	for _, appdata := range allAppData {
		for _, trans := range candidates {
			h := sha256.Sum256(trans)
			for _, label := range labels {
				hk := derivePSKOneWayKeys(psk, label, h[:])
				for _, seq := range seqs {
					ad, err := decryptRecordPayload(hk.Key, hk.IV, seq, ctAppData, appdata)
					if err != nil {
						continue
					}
					// 成功解密 AppData，尝试解析短连接与业务会话
					if sl, err := parseShortlink(ad); err == nil {
						if resp, err := sessionDecrypt(sl.Body, recvKey); err == nil {
							code := extractCode(resp)
							if len(code) == 0 {
								code = findCodeInPB(resp)
							}
							if len(code) > 0 {
								return code, resp, nil
							}
							return nil, resp, nil
						}
						if ints, _, _, herr := decodeWpkgHead(sl.Body); herr == nil {
							if ints[4] != 0 && rejectedErr == nil {
								rejectedErr = &ShortlinkRejectedError{Stage: "transport", Code: int64(int32(ints[4]))}
							} else if ints[23] != 0 && rejectedErr == nil {
								rejectedErr = &ShortlinkRejectedError{Stage: "application", Code: int64(int32(ints[23]))}
							}
						}
					}
					if resp, err := sessionDecrypt(ad, recvKey); err == nil {
						code := extractCode(resp)
						if len(code) == 0 {
							code = findCodeInPB(resp)
						}
						if len(code) > 0 {
							return code, resp, nil
						}
						return nil, resp, nil
					}
				}
			}
		}
	}

	if rejectedErr != nil {
		log.Printf("[0RTT] ShortLink 上游返回明确拒绝: %v", rejectedErr)
		return nil, nil, rejectedErr
	}
	log.Printf("[0RTT] parse0RTTResponse AppData 解密失败: records=%d, encHS=%d, appData=%d", len(recs), len(encHS), len(allAppData))
	return nil, nil, fmt.Errorf("AppData decrypt/parse failed")
}
