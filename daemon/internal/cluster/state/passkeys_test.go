package state

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/hardyos/hardyos/daemon/internal/cluster"
)

const (
	pkBase   = "home.example.net"
	anchorA  = "0f8fad5b-d9cb-469f-a165-70867728950e"
	anchorB  = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	anchorSI = "S-1-5-21-3623811015-3361044348-30300820-1013"
)

func coseKey(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	b, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func credID(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func newCred(t *testing.T, id byte, anchor string) cluster.SyncedPasskey {
	return cluster.SyncedPasskey{ID: credID(id), Anchor: anchor, Handle: bytes.Repeat([]byte{0xAA}, 32), PublicKey: coseKey(t),
		SignCount: 1, Flags: 0x05, RPID: pkBase, Name: "Phone", Transports: []string{"internal", "hybrid"}, Format: "none"}
}

// sharedCluster is threeNodes with a shared base and nas and c1 taking part.
func sharedCluster(t *testing.T) (*fsmHarness, *tnode, *tnode, *tnode) {
	h, nas, c1, w := threeNodes(t)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: pkBase}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "nas"}))
	h.mustApply(c1.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "c1"}))
	return h, nas, c1, w
}

func (h *fsmHarness) cred(id byte) *cluster.SyncedPasskey {
	ps := h.f.Snapshot().Passkeys
	if ps == nil {
		return nil
	}
	return ps.Creds[CredKey(credID(id))]
}

func TestPasskeyBaseAndMembers(t *testing.T) {
	h, nas, c1, w := threeNodes(t)
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "nas"}), "aren't shared")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "Home.Example.net"}), "base domain")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "localhost"}), "base domain")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "a..b"}), "base domain")
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: pkBase}))
	// The witness can't take part (it signs only hello) and has no desktop.
	h.mustRefuse(w.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "w"}), "may not propose")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: "other.example.net", Desktop: "nas"}), "the shared base is")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "sso"}), "sign-in provider")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "Bad_Name"}), "invalid desktop")
	h.mustApply(nas.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "nas"}))
	// Two members can't serve the same desktop name under one base.
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "nas"}), "already serves")
	h.mustApply(c1.sign(t, cluster.CmdPasskeyMember, PasskeyMemberBody{Base: pkBase, Desktop: "c1"}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}))
	// A change made from a stale view (or a second change at once) is
	// refused: From must be the current base (decision 562).
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "new.example.net", From: "", Confirm: pkBase}), "changed meanwhile")
	// With shared passkeys the current base must be confirmed in the entry.
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "new.example.net", From: pkBase}), "confirm")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "", From: pkBase, Confirm: "other.example.net"}), "confirm")
	// A removed one is remembered across the change (decision 560).
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 2, anchorA)}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(2)}}))
	// A new base starts over: passkeys of the old one don't work under it.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "new.example.net", From: pkBase, Confirm: pkBase}))
	ps := h.f.Snapshot().Passkeys
	if ps.Base != "new.example.net" || len(ps.Creds) != 0 || len(ps.Members) != 0 {
		t.Fatalf("after a new base: %+v", ps)
	}
	if _, ok := ps.Removed[CredKey(credID(2))]; !ok {
		t.Fatal("the base change forgot what was removed")
	}
	// No shared passkeys: no confirmation needed, From still is.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "", From: "new.example.net"}))
	if ps := h.f.Snapshot().Passkeys; ps == nil || ps.Base != "" || len(ps.Removed) != 1 {
		t.Fatalf("sharing off: %+v", ps)
	}
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: pkBase, From: ""}))
}

// Nothing removed or purged comes back through passkey.migrate: a server
// that left and rejoins, or kept copies under another base (decision
// 560). A passkey made after its anchor's purge can be shared.
func TestPasskeyTombstones(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	stolen := newCred(t, 1, anchorA)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: stolen}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(1)}}))
	old := newCred(t, 2, anchorB)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: old}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyPurge, PasskeyPurgeBody{Anchor: anchorB}))
	purgedAt := h.f.Snapshot().Passkeys.Purged[anchorB]
	if purgedAt.IsZero() {
		t.Fatal("the purge wasn't recorded")
	}
	// c1 still holds both (it left before, now it is back) and shares them.
	old.Created = purgedAt.Add(-time.Hour)
	unknown := newCred(t, 3, anchorB) // when it was made: unknown
	later := newCred(t, 4, anchorB)
	later.Created = purgedAt.Add(time.Hour)
	h.mustApply(c1.sign(t, cluster.CmdPasskeyMigrate, PasskeyMigrateBody{Creds: []cluster.SyncedPasskey{stolen, old, unknown, later}}))
	if h.cred(1) != nil || h.cred(2) != nil || h.cred(3) != nil {
		t.Fatal("a removed or purged passkey came back")
	}
	if h.cred(4) == nil {
		t.Fatal("a passkey made after the purge wasn't shared")
	}
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: stolen}), "was removed")
	ps := h.f.Snapshot().Passkeys
	if !PasskeyGone(ps, credID(1), anchorA, time.Time{}) || !PasskeyGone(ps, credID(9), anchorB, purgedAt.Add(-time.Minute)) ||
		PasskeyGone(ps, credID(4), anchorB, later.Created) {
		t.Fatal("PasskeyGone")
	}
	// A purge with nothing shared is remembered too.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: "", From: pkBase, Confirm: pkBase}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyPurge, PasskeyPurgeBody{Anchor: anchorSI}))
	if ps := h.f.Snapshot().Passkeys; ps == nil || ps.Purged[anchorSI].IsZero() {
		t.Fatalf("purge without sharing: %+v", ps)
	}
}

// The tombstones are bounded: the oldest go first, the same on every node.
func TestPasskeyTombstoneBound(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var m map[string]time.Time
	for i := 0; i < MaxPasskeyTombstones+3; i++ {
		m = tombstone(m, fmt.Sprintf("k%05d", i), t0.Add(time.Duration(i)*time.Second))
	}
	if len(m) != MaxPasskeyTombstones {
		t.Fatalf("%d tombstones", len(m))
	}
	for i := 0; i < 3; i++ {
		if _, ok := m[fmt.Sprintf("k%05d", i)]; ok {
			t.Fatal("the oldest weren't forgotten first")
		}
	}
}

// One account's churn only evicts its own removal records (review L3).
func TestPasskeyRemovedBoundPerAccount(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var m map[string]cluster.PasskeyTombstone
	m = tombstoneRemoved(m, "victim-old", anchorA, t0)
	for i := 0; i < MaxPasskeyTombstones+50; i++ {
		m = tombstoneRemoved(m, fmt.Sprintf("churn%05d", i), anchorB, t0.Add(time.Duration(i+1)*time.Second))
	}
	if len(m) != MaxPasskeyTombstones {
		t.Fatalf("%d tombstones", len(m))
	}
	if _, ok := m["victim-old"]; !ok {
		t.Fatal("another account's churn evicted its removal record")
	}
	if _, ok := m["churn00000"]; ok {
		t.Fatal("the churning account's oldest record wasn't the one forgotten")
	}
}

func TestPasskeyAddValidation(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	bad := func(mod func(p *cluster.SyncedPasskey), want string) {
		t.Helper()
		p := newCred(t, 9, anchorA)
		mod(&p)
		h.mustRefuse(c1.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: p}), want)
	}
	bad(func(p *cluster.SyncedPasskey) { p.ID = []byte("short") }, "credential id")
	bad(func(p *cluster.SyncedPasskey) { p.ID = bytes.Repeat([]byte{1}, 1024) }, "credential id")
	bad(func(p *cluster.SyncedPasskey) { p.Anchor = "alice" }, "anchor")
	bad(func(p *cluster.SyncedPasskey) { p.Anchor = strings.ToUpper(anchorA) }, "anchor")
	bad(func(p *cluster.SyncedPasskey) { p.Handle = nil }, "user handle")
	bad(func(p *cluster.SyncedPasskey) { p.Handle = make([]byte, 65) }, "user handle")
	bad(func(p *cluster.SyncedPasskey) { p.PublicKey = []byte{0xa1, 0x01} }, "public key")
	bad(func(p *cluster.SyncedPasskey) { p.PublicKey = make([]byte, 4096) }, "public key")
	bad(func(p *cluster.SyncedPasskey) { p.AAGUID = []byte{1, 2, 3} }, "AAGUID")
	bad(func(p *cluster.SyncedPasskey) { p.Transports = []string{"USB!"} }, "transport")
	bad(func(p *cluster.SyncedPasskey) { p.Format = strings.Repeat("x", 40) }, "format")
	bad(func(p *cluster.SyncedPasskey) { p.RPID = "evil.example.net" }, "not the shared base")
	bad(func(p *cluster.SyncedPasskey) { p.Name = "" }, "1-64")
	bad(func(p *cluster.SyncedPasskey) { p.Name = "a\x07b" }, "control")
	bad(func(p *cluster.SyncedPasskey) { p.Passwordless, p.Flags = true, 0x01 }, "verify the person")
	// Unknown fields are refused (strict decoding), and garbage bodies too.
	raw := json.RawMessage(`{"cred":{"id":"AAAA"},"extra":1}`)
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyAdd, raw), "unreadable body")
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyAdd, json.RawMessage(`[1,2,3]`)), "unreadable body")

	h.mustApply(c1.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}))
	got := h.cred(1)
	if got == nil || got.AddedVia != "c1" || got.Created.IsZero() {
		t.Fatalf("added: %+v", got)
	}
	if !bytes.Equal(h.f.Snapshot().Passkeys.Handles[anchorA], got.Handle) {
		t.Fatal("the account's handle wasn't recorded")
	}
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorB)}), "already registered")
	// SIDs are anchors too.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 2, anchorSI)}))
	// Per-account limit.
	for i := 0; i < MaxPasskeysPerAnchor-1; i++ {
		h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, byte(100+i), anchorA)}))
	}
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 200, anchorA)}), "at most 20")
}

func TestPasskeyNotTakingPart(t *testing.T) {
	h, nas, _, _ := threeNodes(t)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyBase, PasskeyBaseBody{Base: pkBase}))
	// nas set the base but doesn't take part (its own base may differ).
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}), "doesn't take part")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 2}), "doesn't take part")
	// Purge needs nothing: it only ever removes.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyPurge, PasskeyPurgeBody{Anchor: anchorA}))
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyPurge, PasskeyPurgeBody{Anchor: "x"}), "anchor")
}

func TestPasskeyUsedCounterAcrossMembers(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}))
	// Signed in on c1 with counter 5, then on nas with 6: both fine.
	h.mustApply(c1.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 5}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 6}))
	if p := h.cred(1); p.SignCount != 6 || p.LastUsedVia != "nas" || p.CloneWarning != nil {
		t.Fatalf("after two uses: %+v", p)
	}
	// Another anchor (a name given to someone else) can't use it.
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorB, SignCount: 9}), "no such passkey")
	// A copy used on c1 with a counter that isn't above the cluster's
	// highest (6, accepted on nas) is a clone, even though c1 last saw 5.
	h.mustApply(c1.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 6}))
	p := h.cred(1)
	if p.CloneWarning == nil || p.CloneWarningVia != "c1" || p.SignCount != 6 {
		t.Fatalf("clone not marked: %+v", p)
	}
	// From then on it works nowhere, whatever the counter.
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 100}), "turned off")
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyUpdate, PasskeyUpdateBody{ID: credID(1), Anchor: anchorA, Passwordless: ptr(true)}), "turned off")

	// Authenticators that always send 0 keep working.
	z := newCred(t, 2, anchorA)
	z.SignCount = 0
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: z}))
	h.mustApply(c1.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(2), Anchor: anchorA, SignCount: 0}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(2), Anchor: anchorA, SignCount: 0}))
	if h.cred(2).CloneWarning != nil {
		t.Fatal("a zero counter was taken for a clone")
	}
	// Passwordless use needs the passkey to allow it.
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(2), Anchor: anchorA, Passwordless: true}), "without the password")
	h.mustApply(nas.sign(t, cluster.CmdPasskeyUpdate, PasskeyUpdateBody{ID: credID(2), Anchor: anchorA, Passwordless: ptr(true), Name: ptr("Key")}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(2), Anchor: anchorA, Passwordless: true}))
	if p := h.cred(2); p.Name != "Key" || !p.Passwordless {
		t.Fatalf("update: %+v", p)
	}
}

func ptr[T any](v T) *T { return &v }

func TestPasskeyRemoveAndPurge(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 2, anchorA)}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 3, anchorB)}))
	// Removed on c1: gone for everyone, and a later use is refused.
	h.mustApply(c1.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(1)}}))
	if h.cred(1) != nil {
		t.Fatal("not removed")
	}
	h.mustRefuse(nas.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 9}), "no such passkey")
	// Another account's passkey can't be removed under this anchor.
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(3)}}), "no such passkey")
	// Keeping a factor: the last usable one isn't removed with KeepOne.
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(2)}, KeepOne: true}), "last working passkey")
	// Two members racing to remove the admin's two passkeys: the log
	// orders them and the second is refused.
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 4, anchorA)}))
	h.mustApply(nas.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(2)}, KeepOne: true}))
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(4)}, KeepOne: true}), "last working passkey")
	// Purge takes every passkey of the anchor, and its handle.
	h.mustApply(c1.sign(t, cluster.CmdPasskeyPurge, PasskeyPurgeBody{Anchor: anchorA}))
	ps := h.f.Snapshot().Passkeys
	if h.cred(4) != nil || ps.Handles[anchorA] != nil || h.cred(3) == nil {
		t.Fatalf("purge: %+v", ps)
	}
	// A removed member stops taking part.
	h.mustApply(nas.sign(t, cluster.CmdMemberRemove, MemberRemoveBody{Node: "c1"}))
	if h.f.Snapshot().Passkeys.Members["c1"] != nil {
		t.Fatal("a removed member still takes part")
	}
}

func TestPasskeyMigrateMergeAndConflict(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	a := newCred(t, 1, anchorA)
	a.SignCount = 3
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: a}))
	// The same passkey from c1 (a retry) merges: the higher counter wins.
	same := a
	same.SignCount = 7
	// The same credential id with another key or account isn't taken, and
	// the shared one is left alone (decision 561).
	evil := newCred(t, 2, anchorB)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: evil}))
	forged := newCred(t, 2, anchorB) // new key
	// Invalid ones are skipped one by one.
	broken := newCred(t, 3, anchorA)
	broken.PublicKey = []byte{1, 2, 3}
	fresh := newCred(t, 4, anchorSI)
	h.mustApply(c1.sign(t, cluster.CmdPasskeyMigrate, PasskeyMigrateBody{Creds: []cluster.SyncedPasskey{same, forged, broken, fresh}}))
	if p := h.cred(1); p.SignCount != 7 || p.CloneWarning != nil {
		t.Fatalf("merge: %+v", p)
	}
	if p := h.cred(2); p.CloneWarning != nil || !bytes.Equal(p.PublicKey, evil.PublicKey) || p.Anchor != anchorB {
		t.Fatalf("conflict: %+v", p)
	}
	if h.cred(3) != nil {
		t.Fatal("an invalid passkey was taken")
	}
	if p := h.cred(4); p == nil || p.AddedVia != "c1" {
		t.Fatalf("fresh: %+v", p)
	}
	h.mustRefuse(c1.sign(t, cluster.CmdPasskeyMigrate, PasskeyMigrateBody{}), "1-20")
}

// Replaying a signed passkey entry (a leader resending old entries) is
// refused by the sequence check: a removed passkey can't come back.
func TestPasskeyReplay(t *testing.T) {
	h, nas, _, _ := sharedCluster(t)
	add := nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)})
	h.mustApply(add)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyRemove, PasskeyRemoveBody{Anchor: anchorA, IDs: [][]byte{credID(1)}}))
	h.mustRefuse(add, "replayed")
	if h.cred(1) != nil {
		t.Fatal("a replayed add brought the passkey back")
	}
}

// Every node computes the same state from the same entries, and a
// snapshot round-trips (the witness holds the shared passkeys too).
func TestPasskeyDeterministic(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, 1, anchorA)}))
	h.mustApply(c1.sign(t, cluster.CmdPasskeyUsed, PasskeyUsedBody{ID: credID(1), Anchor: anchorA, SignCount: 4}))
	other := New()
	for i, e := range h.log {
		other.Apply(uint64(i+1), e)
	}
	a, _ := h.f.Encode()
	b, _ := other.Encode()
	if !bytes.Equal(a, b) {
		t.Fatal("two nodes disagree")
	}
	r := New()
	if err := r.Restore(a); err != nil {
		t.Fatal(err)
	}
	c, _ := r.Encode()
	if !bytes.Equal(a, c) {
		t.Fatal("the snapshot doesn't round-trip")
	}
}

// The record just made is never the one forgotten, even when its time is
// older than the account's others (third review).
func TestPasskeyRemovedKeepsNewest(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var m map[string]cluster.PasskeyTombstone
	for i := 0; i < MaxPasskeyTombstones; i++ {
		m = tombstoneRemoved(m, fmt.Sprintf("k%05d", i), anchorA, t0.Add(time.Hour+time.Duration(i)*time.Second))
	}
	m = tombstoneRemoved(m, "late-but-older", anchorA, t0)
	if _, ok := m["late-but-older"]; !ok || len(m) != MaxPasskeyTombstones {
		t.Fatalf("the new record was evicted (%d)", len(m))
	}
	if _, ok := m["k00000"]; ok {
		t.Fatal("the oldest other record should have gone")
	}
}

// A state from an earlier development head (removal records as bare
// times) still decodes; a strict evidence check ignores those records.
func TestPasskeyTombstoneLegacyDecode(t *testing.T) {
	var ps cluster.PasskeyState
	raw := `{"base":"home.example.net","removed":{"AQID":"2026-01-01T00:00:00Z","BAUG":{"at":"2026-01-02T00:00:00Z","anchor":"` + anchorA + `"}}}`
	if err := json.Unmarshal([]byte(raw), &ps); err != nil {
		t.Fatal(err)
	}
	if r := ps.Removed["AQID"]; !r.At.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || r.Anchor != "" {
		t.Fatalf("legacy record: %+v", r)
	}
	if r := ps.Removed["BAUG"]; r.Anchor != anchorA {
		t.Fatalf("record: %+v", r)
	}
	if PasskeyGone(&ps, []byte{1, 2, 3}, anchorA, time.Time{}) || !PasskeyGone(&ps, []byte{4, 5, 6}, anchorA, time.Time{}) {
		t.Fatal("evidence from tombstones")
	}
	// A legacy record (no anchor) is never evidence, even for "".
	if PasskeyGone(&ps, []byte{1, 2, 3}, "", time.Time{}) {
		t.Fatal("an anchorless record counted")
	}
	// Sharing reads it cautiously: blocked for any account.
	if !PasskeyBlocked(&ps, []byte{1, 2, 3}, anchorB, time.Time{}) || !PasskeyBlocked(&ps, []byte{4, 5, 6}, anchorB, time.Time{}) {
		t.Fatal("PasskeyBlocked")
	}
	// Purge evidence needs the passkey's creation time.
	ps.Purged = map[string]time.Time{anchorB: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)}
	if PasskeyGone(&ps, credID(9), anchorB, time.Time{}) || PasskeyGone(&ps, credID(9), anchorB, time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)) ||
		!PasskeyGone(&ps, credID(9), anchorB, time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("purge evidence")
	}
}

// MigrateCheck takes exactly what applyPasskeyMigrate takes, counting the
// batch (filter review).
func TestMigrateCheckMatchesApplier(t *testing.T) {
	h, nas, c1, _ := sharedCluster(t)
	for i := 0; i < MaxPasskeysPerAnchor-1; i++ {
		h.mustApply(nas.sign(t, cluster.CmdPasskeyAdd, PasskeyAddBody{Cred: newCred(t, byte(100+i), anchorA)}))
	}
	ps := h.f.Snapshot().Passkeys
	m := NewMigrateCheck(ps)
	bad := newCred(t, 1, anchorB)
	bad.PublicKey = []byte{1, 2, 3}
	noUV := newCred(t, 2, anchorB)
	noUV.Passwordless, noUV.Flags = true, 0x01
	first, second := newCred(t, 3, anchorA), newCred(t, 4, anchorA) // one slot left for anchorA
	dup := newCred(t, 100, anchorA)                                 // shared already
	ok := newCred(t, 5, anchorB)
	got := []bool{m.Accepts(bad), m.Accepts(noUV), m.Accepts(first), m.Accepts(second), m.Accepts(dup), m.Accepts(ok), m.Accepts(ok)}
	want := []bool{false, false, true, false, false, true, false}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("accepts %v, want %v", got, want)
		}
	}
	h.mustApply(c1.sign(t, cluster.CmdPasskeyMigrate, PasskeyMigrateBody{Creds: []cluster.SyncedPasskey{bad, noUV, first, second, dup, ok}}))
	after := h.f.Snapshot().Passkeys
	for i, p := range []cluster.SyncedPasskey{bad, noUV, first, second, ok} {
		if (after.Creds[CredKey(p.ID)] != nil) != []bool{false, false, true, false, true}[i] {
			t.Fatalf("the applier disagrees on #%d", i)
		}
	}
}
