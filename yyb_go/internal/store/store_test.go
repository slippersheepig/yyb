package store

import (
	"context"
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
	uin := int64(25985013961898000)
	nick := "Sheep"
	status := "alive"
	pcmgrCreds := map[string]any{
		"provider": "pcmgr",
		"pcmgr": map[string]any{
			"account_id":  int64(998877),
			"loginkey":    "lk-secret",
			"client_guid": "0123456789abcdef0123456789abcdef",
			"unionid":     "union-sheep-1",
		},
	}
	upgraded, err := db.UpdateAccountInPlace(ctx, acc.ID, "new-pcmgr-buffer", &nick, nil, map[string]any{"unionid": "union-sheep-1"}, pcmgrCreds, &status, &uin)
	if err != nil {
		t.Fatalf("UpdateAccountInPlace() error = %v", err)
	}
	if upgraded.ID != acc.ID || upgraded.OpenID != "test-openid" {
		t.Fatalf("UpdateAccountInPlace altered ID/OpenID: got id=%d openid=%q", upgraded.ID, upgraded.OpenID)
	}
	if upgraded.ScanChannel() != "pcmgr" {
		t.Fatalf("upgraded ScanChannel() = %q, want pcmgr", upgraded.ScanChannel())
	}
	if byUnion, err := db.FindAccountByUnionID(ctx, "union-sheep-1"); err != nil || byUnion.ID != acc.ID {
		t.Fatalf("FindAccountByUnionID failed: acc=%#v err=%v", byUnion, err)
	}
	if byPCMgrRef, err := db.ResolveAccount(ctx, "pcmgr:998877"); err != nil || byPCMgrRef.ID != acc.ID {
		t.Fatalf("ResolveAccount(pcmgr:998877) failed: acc=%#v err=%v", byPCMgrRef, err)
	}
}
