package pcmgr

import (
	"encoding/base64"
	"errors"
	"testing"
)

func TestParseBufferResponseAndCredentials(t *testing.T) {
	// Build a valid WMPF ticket protobuf with field 1, field 2, and field 3 = HostAppID.
	ticket := PBBytes(nil, 1, []byte("device-bytes"))
	ticket = PBBytes(ticket, 2, []byte("ticket-bytes"))
	ticket = PBBytes(ticket, 3, []byte(HostAppID))
	encodedTicket := base64.StdEncoding.EncodeToString(ticket)

	// Proto3 omits field 1 when code == 0.
	resp := PBBytes(nil, 3, []byte(encodedTicket))
	got, err := ParseBufferResponse(resp)
	if err != nil {
		t.Fatalf("ParseBufferResponse() error = %v", err)
	}
	if got != encodedTicket {
		t.Fatalf("ParseBufferResponse() = %q, want %q", got, encodedTicket)
	}

	// Non-zero business code must return *BufferRejectedError.
	rejRaw := PBInt(nil, 1, 6)
	_, err = ParseBufferResponse(rejRaw)
	var rej *BufferRejectedError
	if !errors.As(err, &rej) || rej.Code != 6 {
		t.Fatalf("expected BufferRejectedError(6), got %v", err)
	}

	// Credentials validation & half-interval schedule.
	c := Credentials{
		AccountID:     123456,
		LoginKey:      "key-abc",
		ClientGUID:    "0123456789abcdef0123456789abcdef",
		RenewedAt:     1700000000,
		RenewInterval: 30 * 86400,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Credentials.Validate() error = %v", err)
	}
	if want := int64(1700000000 + 15*86400); c.NextRenewAt() != want {
		t.Fatalf("NextRenewAt() = %d, want %d", c.NextRenewAt(), want)
	}
	if c.Identity() != "pcmgr:123456" {
		t.Fatalf("Identity() = %q, want pcmgr:123456", c.Identity())
	}
}

func TestRepeatedShortRenewalSchedule(t *testing.T) {
	base := Credentials{
		AccountID:     123456,
		LoginKey:      "key-initial",
		ClientGUID:    "0123456789abcdef0123456789abcdef",
		RenewedAt:     1700000000,
		RenewInterval: 300,
	}
	// First short (<15d) interval triggers a prompt 60s re-check.
	if got, want := base.NextRenewAt(), int64(1700000060); got != want {
		t.Fatalf("first short NextRenewAt() = %d, want %d", got, want)
	}

	buildRenewResp := func(key string, interval uint64) []byte {
		raw := PBInt(nil, 2, 2)
		raw = PBInt(raw, 3, 123456)
		raw = PBBytes(raw, 4, []byte(key))
		raw = PBInt(raw, 5, interval)
		return raw
	}

	// Second consecutive short interval sets RepeatedShort=true and throttles to >=300s (or interval/2).
	second, err := parseRenew(buildRenewResp("key-second", 120), base, 1700000060)
	if err != nil {
		t.Fatalf("parseRenew(second short) error = %v", err)
	}
	if !second.RepeatedShort {
		t.Fatal("expected RepeatedShort=true after consecutive short intervals")
	}
	if got, want := second.NextRenewAt(), int64(1700000060+300); got != want {
		t.Fatalf("clamped repeated short NextRenewAt() = %d, want %d", got, want)
	}

	third, err := parseRenew(buildRenewResp("key-third", 3600), second, 1700000360)
	if err != nil {
		t.Fatalf("parseRenew(third short) error = %v", err)
	}
	if !third.RepeatedShort {
		t.Fatal("expected RepeatedShort=true for 3600s short interval")
	}
	if got, want := third.NextRenewAt(), int64(1700000360+1800); got != want {
		t.Fatalf("half repeated short NextRenewAt() = %d, want %d", got, want)
	}

	// Returning to normal (>=15d) clears RepeatedShort.
	normal, err := parseRenew(buildRenewResp("key-normal", 20*86400), third, 1700002160)
	if err != nil {
		t.Fatalf("parseRenew(normal) error = %v", err)
	}
	if normal.RepeatedShort {
		t.Fatal("expected RepeatedShort=false once upstream returns >=15d interval")
	}
}
