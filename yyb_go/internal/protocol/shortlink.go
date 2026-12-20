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
	"net"
	"os"
	"sync"
	"time"
)

const legacyDecommissionedShortlinkIP = "120.241.131.173"

var (
	ErrShortlinkPayload = errors.New("AppData decrypt/parse failed")
	type8Prefix         = []byte{0x00, 0x00, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x12}
	earlyAlert          = []byte{0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x01}
)

// ShortlinkResponseError separates unauthenticated MMTLS records from an
// authenticated record whose application ciphertext/payload cannot be read.
type ShortlinkResponseError struct{ Stage string }

func (e *ShortlinkResponseError) Error() string {
	if e.Stage == "mmtls_records" {
		return "response missing ServerHello/AppData"
	}
	return fmt.Sprintf("%s: stage=%s", ErrShortlinkPayload, e.Stage)
}

func (e *ShortlinkResponseError) Unwrap() error {
	if e.Stage == "mmtls_records" {
		return nil
	}
	return ErrShortlinkPayload
}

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

func (e *ShortlinkRejectedError) Unwrap() error { return ErrShortlinkPayload }

// IsApplicationRequestRejection reports whether err is a bare authenticated
// ShortLink application rejection (code=-14).
func IsApplicationRequestRejection(err error) bool {
	switch e := err.(type) {
	case *ShortlinkRejectedError:
		return e.Stage != "transport" && e.Code == -14
	case interface{ Unwrap() []error }:
		children := e.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !IsApplicationRequestRejection(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return IsApplicationRequestRejection(e.Unwrap())
	}
	return false
}

// ShortlinkUnsentError marks a failure that happened before the request bytes
// were written to any ShortLink target (DNS/TCP/proxy dial failure or a local
// build error). Nothing reached WeChat, so the caller may safely retry.
type ShortlinkUnsentError struct{ Cause error }

func (e *ShortlinkUnsentError) Error() string { return e.Cause.Error() }
func (e *ShortlinkUnsentError) Unwrap() error { return e.Cause }

func IsTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

const (
	maxShortlinkAttempts    = 4
	shortlinkBaseCooldown   = 5 * time.Minute
	shortlinkMaxCooldown    = 30 * time.Minute
	shortlinkStrikeResetGap = 2 * time.Hour
)

type shortlinkHealthKey struct {
	ip    string
	port  int
	proxy string
}

type shortlinkPenalty struct {
	until   time.Time
	strikes int
	last    time.Time
}

var shortlinkHealth = struct {
	mu      sync.Mutex
	entries map[shortlinkHealthKey]shortlinkPenalty
	now     func() time.Time
}{
	entries: map[shortlinkHealthKey]shortlinkPenalty{},
	now:     time.Now,
}

func recordShortlinkSuccess(t Target, tcpProxy string) {
	key := shortlinkHealthKey{ip: t.IP, port: t.Port, proxy: tcpProxy}
	shortlinkHealth.mu.Lock()
	delete(shortlinkHealth.entries, key)
	shortlinkHealth.mu.Unlock()
}

func recordShortlinkFailure(t Target, tcpProxy string) {
	key := shortlinkHealthKey{ip: t.IP, port: t.Port, proxy: tcpProxy}
	shortlinkHealth.mu.Lock()
	defer shortlinkHealth.mu.Unlock()
	now := shortlinkHealth.now()
	p := shortlinkHealth.entries[key]
	if !p.last.IsZero() && now.Sub(p.last) > shortlinkStrikeResetGap {
		p.strikes = 0
	}
	p.strikes++
	cooldown := shortlinkBaseCooldown
	for i := 1; i < p.strikes && cooldown < shortlinkMaxCooldown; i++ {
		if cooldown > shortlinkMaxCooldown/2 {
			cooldown = shortlinkMaxCooldown
			break
		}
		cooldown *= 2
	}
	if cooldown > shortlinkMaxCooldown {
		cooldown = shortlinkMaxCooldown
	}
	p.until = now.Add(cooldown)
	p.last = now
	shortlinkHealth.entries[key] = p
}

func isShortlinkDemotedLocked(t Target, tcpProxy string, now time.Time) bool {
	p, ok := shortlinkHealth.entries[shortlinkHealthKey{ip: t.IP, port: t.Port, proxy: tcpProxy}]
	return ok && now.Before(p.until)
}

func sanitizeShortlinkTargets(targets []Target) []Target {
	out := make([]Target, 0, len(targets))
	for _, t := range targets {
		if t.IP == "" || t.IP == legacyDecommissionedShortlinkIP || t.Port <= 0 {
			continue
		}
		out = append(out, t)
	}
	return out
}

func selectShortlinkTargets(targets []Target, tcpProxy string) []Target {
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[Target]bool, len(targets)+len(shortlinkFallbackTargets)+1)
	deduped := make([]Target, 0, len(targets)+len(shortlinkFallbackTargets)+1)
	for _, t := range targets {
		if t.IP == "" || t.IP == legacyDecommissionedShortlinkIP || seen[t] {
			continue
		}
		seen[t] = true
		deduped = append(deduped, t)
	}
	publicMode := len(deduped) == 0 || hasPublicShortlinkTarget(deduped)
	if publicMode {
		for _, t := range shortlinkFallbackTargets {
			if t.IP == "" || t.Port <= 0 || seen[t] {
				continue
			}
			seen[t] = true
			deduped = append(deduped, t)
		}
		domainTarget := Target{IP: shortlinkDomain, Port: 80}
		if !seen[domainTarget] {
			seen[domainTarget] = true
			deduped = append(deduped, domainTarget)
		}
	}

	shortlinkHealth.mu.Lock()
	now := shortlinkHealth.now()
	healthy := make([]Target, 0, len(deduped))
	demoted := make([]Target, 0, len(deduped))
	for _, t := range deduped {
		if isShortlinkDemotedLocked(t, tcpProxy, now) {
			demoted = append(demoted, t)
		} else {
			healthy = append(healthy, t)
		}
	}
	shortlinkHealth.mu.Unlock()

	ordered := make([]Target, 0, len(deduped))
	ordered = append(ordered, healthy...)
	ordered = append(ordered, demoted...)
	if !publicMode || len(ordered) <= maxShortlinkAttempts {
		return ordered
	}

	domainTarget := Target{IP: shortlinkDomain, Port: 80}
	out := append([]Target(nil), ordered[:maxShortlinkAttempts]...)
	hasDomain := false
	for _, t := range out {
		if t == domainTarget {
			hasDomain = true
			break
		}
	}
	if !hasDomain {
		shortlinkHealth.mu.Lock()
		domainHealthy := !isShortlinkDemotedLocked(domainTarget, tcpProxy, shortlinkHealth.now())
		shortlinkHealth.mu.Unlock()
		if domainHealthy {
			out[maxShortlinkAttempts-1] = domainTarget
		}
	}
	return out
}

func shouldDemoteShortlinkError(err error) bool {
	if err == nil {
		return false
	}
	var rejected *ShortlinkRejectedError
	var respErr *ShortlinkResponseError
	if errors.As(err, &rejected) || errors.As(err, &respErr) {
		return false
	}
	return true
}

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
	return send0RTTWithReplay(ctx, targets, entry, recvKey, envelope, timeout, tcpProxy, fallbackDirect, true)
}

func send0RTTWithReplay(ctx context.Context, targets []Target, entry pskEntry, recvKey, envelope []byte, timeout time.Duration, tcpProxy string, fallbackDirect, allowReplay bool) ([]byte, []byte, error) {
	if len(targets) == 0 {
		return nil, nil, &ShortlinkUnsentError{Cause: fmt.Errorf("no ShortLink targets")}
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	candidates := selectShortlinkTargets(targets, tcpProxy)
	var last error
	sent := false
	for i, t := range candidates {
		if err := ctx.Err(); err != nil {
			if last == nil {
				last = err
			}
			break
		}
		remaining := timeout
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			remaining = time.Until(deadline)
			if remaining <= 0 {
				if last == nil {
					if ctx.Err() != nil {
						last = ctx.Err()
					} else {
						last = context.DeadlineExceeded
					}
				}
				break
			}
		}
		left := len(candidates) - i
		attemptBudget := remaining
		if left > 1 && remaining > 0 {
			attemptBudget = max(remaining/time.Duration(left), time.Millisecond)
		}
		code, resp, err := send0RTTRawAttempt(ctx, t, entry, recvKey, envelope, attemptBudget, remaining, tcpProxy, fallbackDirect, allowReplay)
		if err == nil && (len(code) > 0 || len(resp) > 0) {
			recordShortlinkSuccess(t, tcpProxy)
			return code, resp, nil
		}
		if err != nil {
			var slRej *ShortlinkRejectedError
			if errors.As(err, &slRej) {
				recordShortlinkSuccess(t, tcpProxy)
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
		if ctx.Err() == nil && shouldDemoteShortlinkError(last) {
			recordShortlinkFailure(t, tcpProxy)
		}
		var unsent *ShortlinkUnsentError
		if !allowReplay && !errors.As(err, &unsent) {
			return nil, nil, fmt.Errorf("ShortLink response failed (authorization not replayed): %w", last)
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
	return send0RTTRawAttempt(ctx, target, entry, recvKey, envelope, timeout, timeout, tcpProxy, fallbackDirect, true)
}

func send0RTTRawAttempt(ctx context.Context, target Target, entry pskEntry, recvKey, envelope []byte, dialBudget, totalBudget time.Duration, tcpProxy string, fallbackDirect, boundReadBudget bool) ([]byte, []byte, error) {
	body, psk, pskCH, type8, err := build0RTTRequest(entry, envelope)
	if err != nil {
		return nil, nil, &ShortlinkUnsentError{Cause: err}
	}
	path := fmt.Sprintf("/mmtls/%08x", uint32(time.Now().Unix()))
	req := httpPost(path, shortlinkDomain, body)

	dialCtx := ctx
	var cancelDial context.CancelFunc
	if dialBudget > 0 {
		dialCtx, cancelDial = context.WithTimeout(ctx, dialBudget)
	}
	conn, err := dialTCP(dialCtx, target.IP, target.Port, dialBudget, tcpProxy, fallbackDirect)
	if cancelDial != nil {
		cancelDial()
	}
	if err != nil {
		return nil, nil, &ShortlinkUnsentError{Cause: err}
	}
	defer conn.Close()

	ioCtx := ctx
	readTimeout := totalBudget
	var cancelIO context.CancelFunc
	if boundReadBudget && dialBudget > 0 {
		ioCtx, cancelIO = context.WithTimeout(ctx, dialBudget)
		readTimeout = dialBudget
	}
	if cancelIO != nil {
		defer cancelIO()
	}
	stopCancel := context.AfterFunc(ioCtx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(ioDeadline(ioCtx, readTimeout))
	if _, err = conn.Write(req); err != nil {
		if ctxErr := ioCtx.Err(); ctxErr != nil && !IsTimeoutError(err) {
			err = ctxErr
		}
		return nil, nil, err
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		if ctxErr := ioCtx.Err(); ctxErr != nil && !IsTimeoutError(err) {
			err = ctxErr
		}
		return nil, nil, fmt.Errorf("ShortLink response from %s:%d failed: %w", target.IP, target.Port, err)
	}
	if !stopCancel() {
		return nil, nil, ioCtx.Err()
	}
	head, responseBody := splitHTTP(raw)
	if len(responseBody) == 0 {
		log.Printf("[0RTT] ShortLink 响应体为空 (%s:%d): head=%s", target.IP, target.Port, head)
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
		return nil, nil, &ShortlinkResponseError{Stage: "mmtls_records"}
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

	authenticated := false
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
					authenticated = true
					if sl, err := parseShortlink(ad); err == nil {
						if resp, err := sessionDecrypt(sl.Body, recvKey); err == nil {
							return extractCode(resp), resp, nil
						}
						if ints, _, size, herr := decodeWpkgHead(sl.Body); herr == nil && size == len(sl.Body) {
							if ints[4] != 0 && rejectedErr == nil {
								rejectedErr = &ShortlinkRejectedError{Stage: "transport", Code: int64(int32(ints[4]))}
							} else if ints[23] != 0 && rejectedErr == nil {
								rejectedErr = &ShortlinkRejectedError{Stage: "application", Code: int64(int32(ints[23]))}
							}
						}
					}
					if resp, err := sessionDecrypt(ad, recvKey); err == nil {
						return extractCode(resp), resp, nil
					}
				}
			}
		}
	}

	if rejectedErr != nil {
		log.Printf("[0RTT] ShortLink 上游返回明确拒绝: %v", rejectedErr)
		return nil, nil, rejectedErr
	}
	stage := "mmtls_decrypt"
	if authenticated {
		stage = "session_payload"
	}
	log.Printf("[0RTT] parse0RTTResponse AppData 解密失败 (stage=%s): records=%d, encHS=%d, appData=%d", stage, len(recs), len(encHS), len(allAppData))
	return nil, nil, &ShortlinkResponseError{Stage: stage}
}
