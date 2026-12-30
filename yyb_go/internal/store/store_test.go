package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestOpenAndAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "yyb.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	acc, err := db.UpsertAccount(ctx, "test-openid", "test-buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	if acc == nil || acc.OpenID != "test-openid" {
		t.Fatalf("unexpected account: %#v", acc)
	}

	fetched, err := db.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if fetched == nil || fetched.OpenID != "test-openid" {
		t.Fatalf("unexpected fetched account: %#v", fetched)
	}
	if fetched.ScanChannel() != "appstore" {
		t.Fatalf("ScanChannel() = %q, want appstore", fetched.ScanChannel())
	}

	// Simulate in-place upgrade of an existing YYB account when re-scanned via PCMgr:
	// primary ID and OpenID stay preserved while channel & credentials switch to pcmgr.
	uin := int64(10000012345678900)
	nick := "TestUser"
	status := "alive"
	pcmgrCreds := map[string]any{
		"provider": "pcmgr",
		"pcmgr": map[string]any{
			"account_id":  int64(998877),
			"loginkey":    "lk-secret",
			"client_guid": "0123456789abcdef0123456789abcdef",
			"unionid":     "union-test-1",
		},
	}
	upgraded, err := db.UpdateAccountInPlace(ctx, acc.ID, "new-pcmgr-buffer", &nick, nil, map[string]any{"unionid": "union-test-1"}, pcmgrCreds, &status, &uin)
	if err != nil {
		t.Fatalf("UpdateAccountInPlace() error = %v", err)
	}
	if upgraded.ID != acc.ID || upgraded.OpenID != "test-openid" {
		t.Fatalf("UpdateAccountInPlace altered ID/OpenID: got id=%d openid=%q", upgraded.ID, upgraded.OpenID)
	}
	if upgraded.ScanChannel() != "pcmgr" {
		t.Fatalf("upgraded ScanChannel() = %q, want pcmgr", upgraded.ScanChannel())
	}
	if byUnion, err := db.FindAccountByUnionID(ctx, "union-test-1"); err != nil || byUnion.ID != acc.ID {
		t.Fatalf("FindAccountByUnionID failed: acc=%#v err=%v", byUnion, err)
	}
	if byPCMgrRef, err := db.ResolveAccount(ctx, "pcmgr:998877"); err != nil || byPCMgrRef.ID != acc.ID {
		t.Fatalf("ResolveAccount(pcmgr:998877) failed: acc=%#v err=%v", byPCMgrRef, err)
	}

	// Verify DeleteAccountIfUnchanged rejects stale snapshots after a concurrent re-scan (#205).
	staleSnapshot := *upgraded
	rescanStatus := "alive"
	_, err = db.UpdateAccountInPlace(ctx, acc.ID, "rescanned-buffer", &nick, nil, nil, pcmgrCreds, &rescanStatus, &uin)
	if err != nil {
		t.Fatalf("UpdateAccountInPlace(rescan) error = %v", err)
	}
	if err := db.DeleteAccountIfUnchanged(ctx, &staleSnapshot); !errors.Is(err, ErrAccountAuthorizationChanged) {
		t.Fatalf("DeleteAccountIfUnchanged(stale) error = %v, want ErrAccountAuthorizationChanged", err)
	}
	latest, err := db.GetAccount(ctx, acc.ID)
	if err != nil || latest == nil {
		t.Fatalf("account should survive rejected stale delete: acc=%#v err=%v", latest, err)
	}
	if err := db.DeleteAccountIfUnchanged(ctx, latest); err != nil {
		t.Fatalf("DeleteAccountIfUnchanged(latest) error = %v", err)
	}

	// Verify standalone QQBrowser ChannelOpenID extraction on Public().
	qbAcc, err := db.UpsertAccount(ctx, "qbbrowser:oRawQBUser1", "qb-buf", nil, nil, nil, nil, map[string]any{
		"provider": "qbbrowser",
		"qbbrowser": map[string]any{
			"openid": "oRawQBUser1",
		},
	}, &rescanStatus)
	if err != nil {
		t.Fatalf("UpsertAccount(qbbrowser) error = %v", err)
	}
	if got := qbAcc.Public().ChannelOpenID; got != "oRawQBUser1" {
		t.Fatalf("qbAcc.Public().ChannelOpenID = %q, want oRawQBUser1", got)
	}
}
