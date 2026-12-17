package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Review of #58, Low: a later administrator's removal everywhere replaces a
// pending removal's keep-one; a person's own removal only ever adds it.
func TestDeleteLocalKeepOne(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	r := &pkRow{synced: true, credID: []byte{1, 2, 3}, anchor: "guid-a", created: "2026-12-01T00:00:00Z", userID: 1, id: 1}
	keepOne := func() bool {
		t.Helper()
		var k bool
		if err := db.QueryRowContext(ctx, `SELECT keep_one FROM passkey_sync_removed WHERE anchor = 'guid-a'`).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	del := func(keep, admin bool) {
		t.Helper()
		// No such row in user_webauthn here: only the pending record matters.
		if err := deleteLocal(ctx, db, r, time.Now(), keep, admin); !errors.Is(err, ErrPasskeyNotFound) {
			t.Fatalf("deleteLocal: %v", err)
		}
	}
	del(true, false)
	if !keepOne() {
		t.Fatal("own removal with keep-one: not recorded")
	}
	del(false, false)
	if !keepOne() {
		t.Fatal("a later own removal without keep-one dropped it")
	}
	del(false, true)
	if keepOne() {
		t.Fatal("a later administrator's removal everywhere didn't replace keep-one")
	}
	del(true, false)
	if !keepOne() {
		t.Fatal("own removal with keep-one after an admin's: not recorded")
	}
}
