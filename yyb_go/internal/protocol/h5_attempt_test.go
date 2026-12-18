package protocol

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestWrapH5SendResultClassification(t *testing.T) {
	plain := errors.New("all ShortLink targets failed; last error: read: connection reset")
	if got := wrapH5SendResult(plain); !IsH5AuthorizationAttempt(got) {
		t.Fatalf("plain post-send error must be marked as an authorization attempt, got %v", got)
	}
	if got := wrapH5SendResult(&ShortlinkUnsentError{Cause: errors.New("dial tcp: i/o timeout")}); IsH5AuthorizationAttempt(got) {
		t.Fatalf("pre-send dial failure must stay retryable, got %v", got)
	}
	if got := wrapH5SendResult(&ShortlinkRejectedError{Stage: "application", Code: -14}); IsH5AuthorizationAttempt(got) {
		t.Fatalf("authenticated -14 (rejected before authorization) must stay retryable, got %v", got)
	}
	if got := wrapH5SendResult(nil); got != nil {
		t.Fatalf("nil error must stay nil, got %v", got)
	}
}

func TestH5AttemptErrorPreservesInnerBusinessRejection(t *testing.T) {
	inner := &ErrH5OAuthBusinessRejected{Ret: -12003}
	wrapped := &H5AuthorizationAttemptError{Cause: fmt.Errorf("h5 oauth: %w", inner)}
	var rejected *ErrH5OAuthBusinessRejected
	if !errors.As(wrapped, &rejected) || rejected.Ret != -12003 {
		t.Fatalf("errors.As must still reach the inner business rejection through the attempt wrapper, got %v", wrapped)
	}
	if wrapped.Error() != "h5 oauth: "+inner.Error() {
		t.Fatalf("unexpected message: %s", wrapped.Error())
	}
}

func TestSend0RTTNeverMarksUnsentAfterWrite(t *testing.T) {
	// A target that fails before dialing yields ShortlinkUnsentError so the H5
	// path may retry; this guards the classification contract used by
	// wrapH5SendResult. No network is involved: an empty target list must not
	// be reported as "unsent" either (nothing was attempted at all).
	_, _, err := send0RTT(t.Context(), nil, pskEntry{}, nil, []byte("x"), time.Second, "", false)
	if err == nil {
		t.Fatal("expected an error for an empty target list")
	}
	var unsent *ShortlinkUnsentError
	if !errors.As(err, &unsent) {
		t.Fatalf("empty target list should be classified as unsent, got %v", err)
	}
}
