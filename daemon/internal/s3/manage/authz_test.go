package manage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Cross-user isolation without RustFS (decision 583): who may resolve
// which bucket, and that a person learns nothing about buckets they
// can't use (not even whether one exists).
func TestResolveIsolation(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	ids := map[string]int64{}
	accts := &fakeAccounts{m: map[int64]Account{}}
	for _, n := range []string{"alice", "bob", "admin", "off"} {
		role := auth.RoleUser
		if n == "admin" {
			role = auth.RoleAdmin
		}
		u, err := us.Create(ctx, auth.NewUser{Username: n, Role: role, Password: "correct horse battery " + n})
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = u.ID
		accts.set(Account{ID: u.ID, Username: n, Principal: n, Admin: n == "admin", Active: n != "off"})
	}
	st := &Store{DB: db}
	if err := st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddBucket(ctx, "alice-photos", ids["alice"]); err != nil {
		t.Fatal(err)
	}
	if err := st.SetShares(ctx, "alice-photos", []Share{{Principal: s3.Principal{Kind: "user", Name: "off"}, Access: s3.ReadWrite}}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st, Accounts: accts, Endpoint: "http://127.0.0.1:1"}
	// Until a reconcile has brought RustFS in step, nothing resolves.
	if _, _, err := svc.Resolve(ctx, ids["alice"], "alice-photos", "read"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("resolved before a reconcile: %v", err)
	}
	svc.ready.Store(true)

	for _, want := range []string{"read", "write", "owner"} {
		if _, _, err := svc.Resolve(ctx, ids["bob"], "alice-photos", want); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("bob %s: %v", want, err)
		}
	}
	// A bucket that doesn't exist looks the same to bob as one he can't use.
	if _, _, err := svc.Resolve(ctx, ids["bob"], "nobody-has-this", "read"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("missing bucket: %v", err)
	}
	if _, _, err := svc.Resolve(ctx, ids["bob"], "../alice-photos", "read"); err == nil {
		t.Error("bad name resolved")
	}
	// A turned-off account gets nothing, even with a share.
	if _, _, err := svc.Resolve(ctx, ids["off"], "alice-photos", "read"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("turned-off account: %v", err)
	}
	// An administrator manages it with the root account (never as alice).
	c, b, err := svc.Resolve(ctx, ids["admin"], "alice-photos", "owner")
	if err != nil || b.Name != "alice-photos" || c.Creds.AccessKey == s3.IAMUser(ids["alice"]) {
		t.Fatalf("admin: %v", err)
	}
	// Bob's list shows nothing of alice's; the administrator's "all" shows it.
	if v, _ := svc.Visible(ctx, ids["bob"], false); len(v) != 0 {
		t.Fatalf("bob sees %+v", v)
	}
	if v, _ := svc.Visible(ctx, ids["admin"], false); len(v) != 0 {
		t.Fatalf("admin's own list shows others' buckets: %+v", v)
	}
	if v, _ := svc.Visible(ctx, ids["admin"], true); len(v) != 1 || v[0].Access != "admin" {
		t.Fatalf("admin all: %+v", v)
	}
	// Sharing and deleting need the owner (or an administrator).
	if err := svc.SetShares(ctx, ids["bob"], "alice-photos", nil); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("bob shares: %v", err)
	}
	if err := svc.DeleteBucket(ctx, ids["bob"], "alice-photos", "alice-photos", true); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("bob deletes: %v", err)
	}
	if err := svc.DeleteBucket(ctx, ids["alice"], "alice-photos", "alice", true); err == nil {
		t.Error("deleted without typing the name")
	}
	// Keys: someone else's key can't be revoked.
	if err := st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: ids["alice"], Name: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RevokeKey(ctx, ids["bob"], "HLAAAAAAAAAAAAAAAAAA"); !errors.Is(err, ErrNoKey) {
		t.Errorf("bob revoked alice's key: %v", err)
	}
	// Turned off: no keys, no buckets.
	_ = st.SaveSettings(ctx, Settings{Enabled: false, Pool: "tank", MaxBuckets: 100})
	if err := svc.CreateBucket(ctx, ids["alice"], "another"); !errors.Is(err, ErrOff) {
		t.Errorf("create while off: %v", err)
	}
}

// The purge path (a domain account's name passed to another directory
// object) drops keys, shares to the name and the IAM record, and leaves
// buckets without an owner.
func TestPurgeSQL(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.PutUser(ctx, a.ID, "secret")
	_ = st.AddBucket(ctx, "alice-b", a.ID)
	_ = st.AddBucket(ctx, "bob-b", b.ID)
	_ = st.SetShares(ctx, "bob-b", []Share{{Principal: s3.Principal{Kind: "user", Name: "alice"}, Access: s3.ReadOnly}})
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "x"})
	for _, q := range PurgeSQL {
		if _, err := db.ExecContext(ctx, q, a.ID); err != nil {
			t.Fatal(q, err)
		}
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 0 {
		t.Fatal("keys kept")
	}
	if bk, _ := st.Bucket(ctx, "alice-b"); bk.OwnerID != 0 {
		t.Fatal("owner kept")
	}
	if bk, _ := st.Bucket(ctx, "bob-b"); len(bk.Shares) != 0 {
		t.Fatal("share to the name kept")
	}
	if _, err := st.User(ctx, a.ID); err == nil {
		t.Fatal("IAM record kept")
	}
}

type statusCaller struct{ st s3.Status }

func (c statusCaller) Call(_ context.Context, op string, _, out any) error {
	if op != s3.OpStatus {
		return errors.New("not in the test: " + op)
	}
	if p, ok := out.(*s3.Status); ok {
		*p = c.st
	}
	return nil
}

// A RustFS that isn't the one the records are about (not running, its
// dataset not mounted, empty) changes nothing: no record dropped, no key
// revoked.
func TestReconcileGuard(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	_ = st.PutUser(ctx, a.ID, "secret")
	_ = st.AddBucket(ctx, "alice-b", a.ID)
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "x"})
	// An empty RustFS: no users, no buckets.
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/rustfs/admin/") {
			_, _ = w.Write([]byte("{}"))
			return
		}
		_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
	}))
	defer empty.Close()
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Active: true}}}
	for _, stt := range []s3.Status{
		{On: true, Mounted: false, Active: "active"},
		{On: true, Mounted: true, Active: "failed"},
		{On: true, Mounted: true, Active: "active"}, // mounted and running, but empty
	} {
		svc := &Service{Store: st, Accounts: accts, Endpoint: empty.URL, Priv: statusCaller{stt}}
		if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("%+v: %v", stt, err)
		}
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 {
		t.Fatal("a key record was dropped")
	}
	if _, err := st.Bucket(ctx, "alice-b"); err != nil {
		t.Fatal("a bucket record was dropped")
	}

	// When the guard refuses, RustFS's unknown IAM users and stray keys are
	// turned off, never deleted (re-review of #63, M-2); alice's recorded
	// key and records stay; the endpoint stays closed.
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled", "hl-u999": "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLBBBBBBBBBBBBBBBBBB": s3.IAMUser(a.ID)})
	defer rfs.Close()
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: statusCaller{s3.Status{On: true, Mounted: false, Active: "active"}}}
	svc.ready.Store(true)
	res, err := svc.Reconcile(ctx)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatal(err)
	}
	if svc.Ready() {
		t.Fatal("ready after a guard refusal")
	}
	if rfs.deletes() != 0 || rfs.userStatus("hl-u999") != "disabled" || rfs.keyStatus("HLBBBBBBBBBBBBBBBBBB") != "off" ||
		rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "on" || rfs.userStatus(s3.IAMUser(a.ID)) != "enabled" {
		t.Fatalf("calls:\n%s", rfs.log())
	}
	if res == nil || res.DisabledUsers != 1 || res.DisabledKeys != 1 {
		t.Fatalf("%+v", res)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 {
		t.Fatal("a key record was dropped")
	}
	// A guard refusal with unknowns seen latches a wait (review of #69,
	// M2): the guard passing again doesn't let a pass delete them.
	svc.mu.Lock()
	w, _ := svc.waitingLocked(ctx)
	svc.mu.Unlock()
	if !w {
		t.Fatal("a guard refusal with unknowns didn't latch a wait")
	}
}

// fakeRustFS is RustFS's admin API and ListBuckets, in memory.
type fakeRustFS struct {
	*httptest.Server
	mu    sync.Mutex
	users map[string]string // IAM user -> enabled/disabled
	keys  map[string]string // access key -> parent
	keyOn map[string]string // access key -> on/off
	calls []string
	// failOnce: the next status change of these access keys fails.
	failOnce map[string]bool
}

func newFakeRustFS(users, keys map[string]string) *fakeRustFS {
	f := &fakeRustFS{users: users, keys: keys, keyOn: map[string]string{}}
	for k := range keys {
		f.keyOn[k] = "on"
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

func (f *fakeRustFS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := strings.TrimPrefix(r.URL.Path, "/rustfs/admin/v3/")
	q := r.URL.Query()
	f.calls = append(f.calls, r.Method+" "+op+"?"+r.URL.RawQuery)
	switch op {
	case "list-users":
		out := map[string]map[string]string{}
		for u, st := range f.users {
			out[u] = map[string]string{"status": st}
		}
		_ = json.NewEncoder(w).Encode(out)
	case "list-service-accounts":
		var acc []map[string]string
		for k, p := range f.keys {
			if p == q.Get("user") {
				acc = append(acc, map[string]string{"accessKey": k, "parentUser": p, "accountStatus": f.keyOn[k]})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"accounts": acc})
	case "remove-user":
		delete(f.users, q.Get("accessKey"))
		for k, p := range f.keys {
			if p == q.Get("accessKey") {
				delete(f.keys, k)
			}
		}
	case "delete-service-accounts":
		delete(f.keys, q.Get("accessKey"))
	case "set-user-status":
		f.users[q.Get("accessKey")] = q.Get("status")
	case "add-user":
		if _, ok := f.users[q.Get("accessKey")]; !ok {
			f.users[q.Get("accessKey")] = "disabled"
		}
	case "update-service-account":
		if f.failOnce[q.Get("accessKey")] {
			delete(f.failOnce, q.Get("accessKey"))
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"Code":"InternalError","Message":"busy"}`))
			return
		}
		var b struct {
			NewStatus string `json:"newStatus"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.keyOn[q.Get("accessKey")] = b.NewStatus
	default:
		if strings.HasPrefix(r.URL.Path, "/rustfs/admin/") {
			_, _ = w.Write([]byte("{}"))
			return
		}
		_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
	}
}

func (f *fakeRustFS) deletes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "DELETE remove-user") || strings.HasPrefix(c, "DELETE delete-service-accounts") {
			n++
		}
	}
	return n
}

func (f *fakeRustFS) userStatus(u string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.users[u]
}

func (f *fakeRustFS) keyStatus(k string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.keys[k]; !ok {
		return ""
	}
	return f.keyOn[k]
}

func (f *fakeRustFS) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

// manifestCaller is root for these tests: running and mounted, and the
// dataset's manifest (or an error reading it).
type manifestCaller struct {
	m   s3.Manifest
	err error
}

func (c manifestCaller) Call(_ context.Context, op string, _, out any) error {
	switch op {
	case s3.OpStatus:
		*out.(*s3.Status) = s3.Status{On: true, Mounted: true, Active: "active"}
	case s3.OpManifestRead:
		if c.err != nil {
			return c.err
		}
		*out.(*s3.Manifest) = c.m
	case s3.OpManifest:
	default:
		return errors.New("not in the test: " + op)
	}
	return nil
}

// A restored dataset on a server with no S3 records (a fresh install,
// ids that don't all match; re-review of #63, M-2 and M-3): nothing is
// deleted or adopted on its own; RustFS's accounts and keys are turned
// off and the endpoint stays closed. An administrator sees what can be
// restored, restores it with the typed confirmation (only the matching
// account, only its listed keys, turned on again), and the next pass
// removes the rest. Restoring again, or after a later rollback, adopts
// nothing.
func TestRestoreAccountsOnlyByAdministrator(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled", s3.IAMUser(b.ID): "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLBBBBBBBBBBBBBBBBBB": s3.IAMUser(b.ID)})
	defer rfs.Close()
	// bob's id belongs to someone else in the manifest.
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: 5 << 30}, {ID: b.ID, Principal: "someone-else", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}, {AccessKey: "HLBBBBBBBBBBBBBBBBBB", UserID: b.ID, Name: "x"},
			// bob's key, claimed for alice: RustFS has it under bob, so it's never alice's.
			{AccessKey: "HLBBBBBBBBBBBBBBBBBB", UserID: a.ID, Name: "stolen"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}, b.ID: {ID: b.ID, Username: "bob", Principal: "bob", Active: true}}}

	// An unreadable manifest: nothing can be restored, nothing is deleted.
	bad := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{err: errors.New("unreadable")}}
	if _, err := bad.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || bad.Ready() {
		t.Fatalf("records empty: %v", err)
	}
	if att, err := bad.Attention(ctx); err != nil || att.CanRestore || !att.Waiting || len(att.Unknown) != 2 {
		t.Fatalf("attention: %+v %v", att, err)
	}
	if _, err := bad.RestoreAccounts(ctx, ConfirmRestore, planDigest(nil)); err == nil {
		t.Fatal("restored from an unreadable manifest")
	}
	if rfs.deletes() != 0 || rfs.userStatus(s3.IAMUser(a.ID)) != "disabled" || rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "on" {
		t.Fatalf("calls:\n%s", rfs.log())
	}

	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || svc.Ready() {
		t.Fatalf("records empty: %v", err)
	}
	if n, _ := st.Users(ctx); len(n) != 0 {
		t.Fatal("records made on their own")
	}
	att, err := svc.Attention(ctx)
	if err != nil || !att.CanRestore || len(att.Restorable) != 1 || att.Restorable[0].UserID != a.ID || len(att.Restorable[0].Keys) != 1 || att.Restorable[0].Keys[0] != "laptop" {
		t.Fatalf("attention: %+v %v", att, err)
	}
	if _, err := svc.RestoreAccounts(ctx, "yes", att.PlanDigest); err == nil {
		t.Fatal("restored without the typed confirmation")
	}
	// Only exactly the plan shown (third review of #63, L-1).
	for _, d := range []string{"", planDigest(nil), strings.Repeat("0", 64)} {
		if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, d); err == nil {
			t.Fatalf("restored with digest %q", d)
		}
	}
	got, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest)
	if err != nil || len(got) != 1 || got[0].UserID != a.ID {
		t.Fatalf("restore: %+v %v", got, err)
	}
	if u, err := st.User(ctx, a.ID); err != nil || u.Limit != 5<<30 {
		t.Fatalf("alice: %+v %v", u, err)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 || k[0].Name != "laptop" {
		t.Fatalf("alice's keys: %+v", k)
	}
	if _, err := st.User(ctx, b.ID); err == nil {
		t.Fatal("bob's record made from someone else's")
	}
	// Records now: the next pass removes bob's leftovers and opens.
	res, err := svc.Reconcile(ctx)
	if err != nil || !svc.Ready() || res.RemovedUsers != 1 {
		t.Fatalf("after restoring: %+v %v", res, err)
	}
	if rfs.userStatus(s3.IAMUser(a.ID)) != "enabled" || rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "on" || rfs.userStatus(s3.IAMUser(b.ID)) != "" {
		t.Fatalf("calls:\n%s", rfs.log())
	}
	if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err == nil {
		t.Fatal("restored over existing records")
	}
	// A rollback brings back an older state with an extra key under alice
	// that the manifest lists: never adopted (alice has records), removed.
	rfs.mu.Lock()
	rfs.keys["HLCCCCCCCCCCCCCCCCCC"], rfs.keyOn["HLCCCCCCCCCCCCCCCCCC"] = s3.IAMUser(a.ID), "on"
	rfs.mu.Unlock()
	m.Keys = append(m.Keys, s3.ManifestKey{AccessKey: "HLCCCCCCCCCCCCCCCCCC", UserID: a.ID, Name: "attacker"})
	svc.Priv = manifestCaller{m: m}
	if res, err := svc.Reconcile(ctx); err != nil || res.RemovedKeys != 1 {
		t.Fatalf("after a rollback: %+v %v", res, err)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 || rfs.keyStatus("HLCCCCCCCCCCCCCCCCCC") != "" {
		t.Fatalf("keys: %+v", k)
	}
}

// CleanUp removes what a reconcile only turned off, on the typed
// confirmation.
func TestCleanUpByAdministrator(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{"hl-u41": "enabled"}, map[string]string{"HLAAAAAAAAAAAAAAAAAA": "hl-u41"})
	defer rfs.Close()
	svc := &Service{Store: st, Accounts: &fakeAccounts{m: map[int64]Account{}}, Endpoint: rfs.URL, Priv: manifestCaller{err: errors.New("none")}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	if _, err := svc.CleanUp(ctx, "clean"); err == nil {
		t.Fatal("cleaned up without the typed confirmation")
	}
	if res, err := svc.CleanUp(ctx, ConfirmCleanUp); err != nil || res.RemovedUsers != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := svc.Reconcile(ctx); err != nil || !svc.Ready() {
		t.Fatalf("after cleaning up: %v", err)
	}
}

// Security review of #63: shares made to a name go with the account (M2),
// and a suspension is kept in the database until cleared (H1).
func TestSharesGoWithAccountAndSuspension(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "Bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.AddBucket(ctx, "alice-b", a.ID)
	if err := st.SetShares(ctx, "alice-b", []Share{{Principal: s3.Principal{Kind: "user", Name: "Bob"}, Access: s3.ReadOnly},
		{Principal: s3.Principal{Kind: "user", Name: `HOME\carol`}, Access: s3.ReadOnly}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Suspend(ctx, b.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if m, _ := st.Suspended(ctx); !m[b.ID] {
		t.Fatal("not suspended")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, b.ID); err != nil {
		t.Fatal(err)
	}
	bk, err := st.Bucket(ctx, "alice-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(bk.Shares) != 1 || !strings.EqualFold(bk.Shares[0].Principal.Name, `home\carol`) {
		t.Fatalf("shares after deleting Bob: %+v", bk.Shares)
	}
	if m, _ := st.Suspended(ctx); m[b.ID] {
		t.Fatal("suspension outlived the account")
	}
	// A new account with the name gets nothing Bob was given.
	b2, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery c"})
	if g := GrantsFor(Account{ID: b2.ID, Username: "bob", Principal: "bob", Active: true}, []Bucket{*bk}); len(g) != 0 {
		t.Fatalf("grants: %+v", g)
	}
	_ = st.Suspend(ctx, a.ID, "test")
	if cleared, _ := st.Unsuspend(ctx, a.ID); !cleared {
		t.Fatal("not cleared")
	}
}

// Third review of #63, M-A: while an administrator's decision waits, an
// ordinary person can't end it by getting an S3 account (which would make
// the records non-empty, so the next pass deleted everyone else's): not
// before the first pass, not after it, not after a restart. Only CleanUp
// or RestoreAccounts end the wait.
func TestWaitingForAdminHoldsAgainstNewAccounts(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := (&auth.Users{DB: db}).Create(ctx, auth.NewUser{Username: "carol", Role: auth.RoleUser, Password: "correct horse battery c"})
	if err != nil {
		t.Fatal(err)
	}
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{"hl-u41": "enabled", "hl-u42": "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": "hl-u41", "HLBBBBBBBBBBBBBBBBBB": "hl-u42"})
	defer rfs.Close()
	accts := &fakeAccounts{m: map[int64]Account{c.ID: {ID: c.ID, Username: "carol", Principal: "carol", Active: true}}}
	mk := func() *Service {
		return &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{err: errors.New("none")}}
	}
	untouched := func(when string) {
		t.Helper()
		if rfs.deletes() != 0 || rfs.userStatus("hl-u41") == "" || rfs.userStatus("hl-u42") == "" {
			t.Fatalf("%s: calls:\n%s", when, rfs.log())
		}
		if rows, _ := st.Users(ctx); len(rows) != 0 {
			t.Fatalf("%s: records made: %+v", when, rows)
		}
	}
	// Before any pass: records empty and RustFS has IAM users.
	svc := mk()
	if _, _, err := svc.CreateKey(ctx, c.ID, "laptop", nil); !errors.Is(err, ErrWaitingForAdmin) {
		t.Fatalf("before a pass: %v", err)
	}
	untouched("before a pass")
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	if err := svc.CreateBucket(ctx, c.ID, "carols-bucket"); !errors.Is(err, ErrWaitingForAdmin) {
		t.Fatalf("waiting: %v", err)
	}
	if _, _, err := svc.CreateKey(ctx, c.ID, "laptop", nil); !errors.Is(err, ErrWaitingForAdmin) {
		t.Fatalf("waiting: %v", err)
	}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || svc.Ready() {
		t.Fatalf("second pass: %v", err)
	}
	untouched("after the passes")
	// Even with a record made some other way, the wait holds: nothing is
	// deleted until an administrator decides.
	if err := st.PutUser(ctx, c.ID, strings.Repeat("s", 40)); err != nil {
		t.Fatal(err)
	}
	rfs.mu.Lock()
	rfs.users[s3.IAMUser(c.ID)] = "enabled"
	rfs.mu.Unlock()
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || rfs.deletes() != 0 {
		t.Fatalf("with a record: %v\n%s", err, rfs.log())
	}
	// A restart remembers the wait.
	svc2 := mk()
	if _, err := svc2.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || rfs.deletes() != 0 {
		t.Fatalf("after a restart: %v\n%s", err, rfs.log())
	}
	svc2.mu.Lock()
	err = svc2.mayCreateLocked(ctx, svc2.client(s3.Creds{}))
	svc2.mu.Unlock()
	if !errors.Is(err, ErrWaitingForAdmin) {
		t.Fatalf("after a restart: %v", err)
	}
	// The administrator decides; then the passes go on as usual.
	if res, err := svc2.CleanUp(ctx, ConfirmCleanUp); err != nil || res.RemovedUsers != 2 || len(res.RemovedNames) != 2 {
		t.Fatalf("clean up: %+v %v", res, err)
	}
	if _, err := svc2.Reconcile(ctx); err != nil || !svc2.Ready() {
		t.Fatalf("after cleaning up: %v", err)
	}
	if a, _ := svc2.Attention(ctx); a.Waiting {
		t.Fatalf("still waiting: %+v", a)
	}
}

// Close keeps a pass that began before it from opening the endpoint.
func TestCloseBeatsAnOlderPass(t *testing.T) {
	s := &Service{}
	gen := s.generation()
	s.Close()
	s.setReadyFor(gen, true)
	if s.Ready() {
		t.Fatal("opened by a pass older than Close")
	}
	s.setReadyFor(s.generation(), true)
	if !s.Ready() {
		t.Fatal("a current pass didn't open it")
	}
}

// Final check of #63, Low-1 and Low-3: while a decision waits, Sync only
// turns off the IAM user of an account that's still here (it may be
// restorable) and removes it only once the account is deleted; a
// restore that partly fails keeps nothing and can be tried again.
func TestWaitingSyncAndFailedRestore(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled", s3.IAMUser(b.ID): "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLBBBBBBBBBBBBBBBBBB": s3.IAMUser(b.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}, {ID: b.ID, Principal: "bob", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}, {AccessKey: "HLBBBBBBBBBBBBBBBBBB", UserID: b.ID, Name: "phone"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}, b.ID: {ID: b.ID, Username: "bob", Principal: "bob", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	// rfs.users is turned off by the pass; set alice's back on to see Sync.
	rfs.mu.Lock()
	rfs.users[s3.IAMUser(a.ID)] = "enabled"
	rfs.mu.Unlock()
	if err := svc.Sync(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if rfs.userStatus(s3.IAMUser(a.ID)) != "disabled" || rfs.deletes() != 0 {
		t.Fatalf("sync of an existing account:\n%s", rfs.log())
	}
	att, err := svc.Attention(ctx)
	if err != nil || len(att.Restorable) != 2 {
		t.Fatalf("attention: %+v %v", att, err)
	}
	// A restore that partly fails keeps nothing and still waits.
	rfs.mu.Lock()
	rfs.failOnce = map[string]bool{"HLBBBBBBBBBBBBBBBBBB": true}
	rfs.mu.Unlock()
	if got, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err == nil || got != nil {
		t.Fatalf("partial restore: %+v %v", got, err)
	}
	if empty, _ := svc.recordsEmptyLocked(ctx); !empty {
		t.Fatal("records kept after a failed restore")
	}
	svc.mu.Lock()
	w, _ := svc.waitingLocked(ctx)
	svc.mu.Unlock()
	if !w {
		t.Fatal("a failed restore ended the wait")
	}
	if rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "off" || rfs.userStatus(s3.IAMUser(a.ID)) != "disabled" {
		t.Fatalf("undo left keys on:\n%s", rfs.log())
	}
	// Tried again, it works.
	if got, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err != nil || len(got) != 2 {
		t.Fatalf("retry: %+v %v", got, err)
	}
	if rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "on" || rfs.keyStatus("HLBBBBBBBBBBBBBBBBBB") != "on" {
		t.Fatalf("keys after the retry:\n%s", rfs.log())
	}
	// Once the account itself is deleted, Sync removes its IAM user.
	if _, err := db.ExecContext(ctx, `DELETE FROM s3_keys WHERE user_id = ?`, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM s3_users WHERE user_id = ?`, b.ID); err != nil {
		t.Fatal(err)
	}
	delete(accts.m, b.ID)
	if err := svc.Sync(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if rfs.userStatus(s3.IAMUser(b.ID)) != "" {
		t.Fatalf("deleted account's IAM user kept:\n%s", rfs.log())
	}
}

func latchNow(t *testing.T, svc *Service) string {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	l, err := svc.latchLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func markerNow(t *testing.T, svc *Service) *restoreMarker {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	mk, err := svc.markerLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

func waitingNow(t *testing.T, svc *Service) bool {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	w, err := svc.waitingLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// Review of #69, M2: records here, the wrong storage (guard refuses) and
// bob's IAM user unknown: the wait latches, so alice's next key and the
// guard passing again don't let a pass delete bob's (restorable) user.
func TestGuardRefusalLatchesWithUnknowns(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled", s3.IAMUser(b.ID): "enabled"},
		map[string]string{"HLBBBBBBBBBBBBBBBBBB": s3.IAMUser(b.ID)})
	defer rfs.Close()
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}, b.ID: {ID: b.ID, Username: "bob", Principal: "bob", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: statusCaller{s3.Status{On: true, Mounted: false, Active: "active"}}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrUnsafe) {
		t.Fatal(err)
	}
	if !waitingNow(t, svc) {
		t.Fatal("not latched")
	}
	// The right storage again; alice is synced; passes run.
	svc.Priv = manifestCaller{err: errors.New("none")}
	_ = svc.Sync(ctx, a.ID)
	for i := 0; i < 2; i++ {
		if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	if rfs.deletes() != 0 || rfs.userStatus(s3.IAMUser(b.ID)) == "" {
		t.Fatalf("bob's IAM user deleted without an administrator:\n%s", rfs.log())
	}
	// Dismiss (review of #69, L1) refuses while bob's is there and never
	// removes anything; with nothing unknown it ends the wait.
	if err := svc.Dismiss(ctx, "yes"); err == nil {
		t.Fatal("dismissed without the phrase")
	}
	if err := svc.Dismiss(ctx, ConfirmDismiss); !errors.Is(err, ErrStillUnknown) || rfs.deletes() != 0 {
		t.Fatalf("dismiss with an unknown user: %v\n%s", err, rfs.log())
	}
	rfs.mu.Lock()
	delete(rfs.users, s3.IAMUser(b.ID))
	delete(rfs.keys, "HLBBBBBBBBBBBBBBBBBB")
	rfs.mu.Unlock()
	// A marker goes with the wait (one transaction).
	svc.mu.Lock()
	_ = svc.saveMarkerLocked(ctx, &restoreMarker{Run: "x", Digest: "x", Latch: "x"})
	svc.mu.Unlock()
	if err := svc.Dismiss(ctx, ConfirmDismiss); err != nil || waitingNow(t, svc) || markerNow(t, svc) != nil {
		t.Fatalf("dismiss with nothing unknown: %v", err)
	}
	if _, err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("after dismissing: %v", err)
	}
}

// Review of #69, M1: a domain account row that passed to another person
// (purged): Purge removes the predecessor's IAM user even while waiting,
// and a restored manifest never offers the predecessor's keys to the new
// owner (tombstone, anchors); the successor's own entry still matches.
// Domain accounts in manifests without anchors don't match either.
func TestPurgedPendingIsInactive(t *testing.T) {
	for _, c := range []struct {
		anchor string
		from   []string
		want   bool
	}{{"g1", nil, false}, {"", []string{"g0"}, true}, {"g0", []string{"g0"}, true}, {"G0", []string{"g0"}, true}, {"g1", []string{"g0"}, false}} {
		if got := PurgedPending(c.anchor, c.from); got != c.want {
			t.Errorf("%q %v: %v", c.anchor, c.from, got)
		}
	}
}

func TestPurgedPredecessorNeverRestored(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "old laptop"})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled"}, map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID)})
	defer rfs.Close()
	// The predecessor's entry, as a manifest written before the purge.
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: `HOME\alice`, Limit: -1, Domain: true, Anchor: "guid-old"}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "old laptop"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: `HOME\alice`, Active: true, Domain: true, Anchor: "guid-old"}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	// The purge (oidc's purgePredecessor runs PurgeSQL in its transaction).
	for _, q := range PurgeSQL {
		if _, err := db.ExecContext(ctx, q, a.ID); err != nil {
			t.Fatal(q, err)
		}
	}
	if _, err := db.ExecContext(ctx, TombstoneSQL, a.ID, "guid-old"); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.Purged(ctx); len(p[a.ID]) != 1 || p[a.ID][0] != "guid-old" {
		t.Fatalf("tombstone: %+v", p)
	}
	// Sync alone (another hook) only turns it off; the pass then waits.
	if err := svc.Sync(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	att, err := svc.Attention(ctx)
	if err != nil || att.CanRestore || len(att.Restorable) != 0 {
		t.Fatalf("the predecessor's keys offered: %+v %v", att, err)
	}
	if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err == nil {
		t.Fatal("restored the predecessor's keys")
	}
	// The purge hook removes it at once, whatever waits.
	if err := svc.Purge(ctx, a.ID); err != nil || rfs.userStatus(s3.IAMUser(a.ID)) != "" || rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "" {
		t.Fatalf("purge: %v\n%s", err, rfs.log())
	}
	// Identity rules.
	local := Account{ID: 1, Principal: "bob"}
	dom := Account{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "g1"}
	for _, c := range []struct {
		a      Account
		mu     s3.ManifestUser
		purged []string
		want   bool
	}{
		{local, s3.ManifestUser{ID: 1, Principal: "bob"}, nil, true},
		{local, s3.ManifestUser{ID: 1, Principal: "bob"}, []string{""}, false},
		{dom, s3.ManifestUser{ID: 1, Principal: `HOME\bob`}, nil, false},
		{dom, s3.ManifestUser{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "g0"}, nil, false},
		{dom, s3.ManifestUser{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "G1"}, nil, true},
		// The new owner's own entry, after their anchor was recorded.
		{dom, s3.ManifestUser{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "g1"}, []string{"g0"}, true},
		// A non-interactive replace: the row still carries the
		// predecessor's anchor, and so does the manifest (review of #69).
		{Account{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "guid-old"}, s3.ManifestUser{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "guid-old"}, []string{"guid-old"}, false},
		{dom, s3.ManifestUser{ID: 1, Principal: `HOME\bob`, Domain: true, Anchor: "g1"}, []string{"G1"}, false},
		{Account{ID: 1, Principal: `HOME\bob`, Domain: true}, s3.ManifestUser{ID: 1, Domain: true, Anchor: ""}, nil, false},
	} {
		if got := sameIdentity(c.a, c.mu, c.purged); got != c.want {
			t.Errorf("%+v %+v purged %v: %v", c.a, c.mu, c.purged, got)
		}
	}
}

// Review of #69, L2: hardyd stopped half way through a restore (some of
// the plan's records made, the wait still latched): the same plan is
// offered and can be finished; other records still refuse it.
func TestInterruptedRestoreCanFinish(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	b, _ := us.Create(ctx, auth.NewUser{Username: "bob", Role: auth.RoleUser, Password: "correct horse battery b"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled", s3.IAMUser(b.ID): "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLBBBBBBBBBBBBBBBBBB": s3.IAMUser(b.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}, {ID: b.ID, Principal: "bob", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}, {AccessKey: "HLBBBBBBBBBBBBBBBBBB", UserID: b.ID, Name: "phone"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}, b.ID: {ID: b.ID, Username: "bob", Principal: "bob", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	// Records without a marker are never taken for an interrupted restore.
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	att, _ := svc.Attention(ctx)
	if att.CanRestore {
		t.Fatal("offered without a marker")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM s3_users`); err != nil {
		t.Fatal(err)
	}
	// A run that stopped half way: its marker, then alice's record and key.
	svc.mu.Lock()
	plan, err := svc.planLocked(ctx)
	if err == nil {
		mk := markerFor(plan, planDigest(plan), "an-earlier-run")
		mk.Latch, err = svc.latchLocked(ctx)
		if err == nil {
			err = svc.saveMarkerLocked(ctx, mk)
		}
	}
	svc.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"})
	// A key the marker doesn't list (or under another name) spoils it.
	_ = st.AddKey(ctx, Key{AccessKey: "HLZZZZZZZZZZZZZZZZZZ", UserID: a.ID, Name: "laptop"})
	svc.attView.Store(nil)
	if att, _ := svc.Attention(ctx); att.CanRestore {
		t.Fatal("offered with a record the marker doesn't list")
	}
	_ = st.RemoveKey(ctx, "HLZZZZZZZZZZZZZZZZZZ")
	// After the restart (another service, no pass yet): offered and finished.
	svc2 := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	att, err = svc2.Attention(ctx)
	if err != nil || !att.CanRestore || len(att.Restorable) != 2 {
		t.Fatalf("attention: %+v %v", att, err)
	}
	if got, err := svc2.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err != nil || len(got) != 2 {
		t.Fatalf("finishing: %+v %v", got, err)
	}
	if k, _ := st.Keys(ctx, 0); len(k) != 2 || waitingNow(t, svc2) {
		t.Fatalf("keys %+v, waiting %v", k, waitingNow(t, svc2))
	}
	svc2.mu.Lock()
	left, _ := svc2.markerLocked(ctx)
	svc2.mu.Unlock()
	if left != nil {
		t.Fatal("marker kept after finishing")
	}
}

// Review of #69: a stale marker (a run that stopped half way) is undone
// by the next run's first pass, removing only what it lists.
func TestStaleRestoreMarkerUndone(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled"}, map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	mk := &restoreMarker{Run: "an-earlier-run", Digest: "x", Users: []markerUser{{UserID: a.ID, IAM: s3.IAMUser(a.ID)}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}}, Latch: latchNow(t, svc)}
	svc.mu.Lock()
	_ = svc.saveMarkerLocked(ctx, mk)
	svc.mu.Unlock()
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"})
	rfs.mu.Lock()
	rfs.users[s3.IAMUser(a.ID)] = "enabled"
	rfs.mu.Unlock()
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	if empty, _ := svc.recordsEmptyLocked(ctx); !empty {
		t.Fatal("stale restore not undone")
	}
	if rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "off" || rfs.userStatus(s3.IAMUser(a.ID)) != "disabled" {
		t.Fatalf("undo left things on:\n%s", rfs.log())
	}
}

// Review of #69: records here, a transient guard refusal latched the
// wait, and a rollback brought back revoked key K (the manifest lists
// it): no marker, so nothing is offered or restored and K stays off.
func TestRevokedKeyAfterRollbackNeverRestored(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	_ = st.SetLimit(ctx, a.ID, 7<<30)
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLKKKKKKKKKKKKKKKKKK": s3.IAMUser(a.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}, {AccessKey: "HLKKKKKKKKKKKKKKKKKK", UserID: a.ID, Name: "revoked"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: statusCaller{s3.Status{On: true, Mounted: false, Active: "active"}}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrUnsafe) || !waitingNow(t, svc) {
		t.Fatalf("guard: %v", err)
	}
	if rfs.keyStatus("HLKKKKKKKKKKKKKKKKKK") != "off" {
		t.Fatalf("K not turned off:\n%s", rfs.log())
	}
	svc.Priv = manifestCaller{m: m}
	svc.attView.Store(nil)
	att, err := svc.Attention(ctx)
	if err != nil || att.CanRestore {
		t.Fatalf("offered: %+v %v", att, err)
	}
	svc.mu.Lock()
	plan, _ := svc.planLocked(ctx)
	svc.mu.Unlock()
	if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, planDigest(plan)); err == nil {
		t.Fatal("restored over live records")
	}
	if rfs.keyStatus("HLKKKKKKKKKKKKKKKKKK") != "off" {
		t.Fatalf("revoked key turned on again:\n%s", rfs.log())
	}
	if u, _ := st.User(ctx, a.ID); u == nil || u.Limit != 7<<30 {
		t.Fatalf("limit overwritten: %+v", u)
	}
}

// Low finding of earlier reviews: finishing a restore ends the wait and
// drops the marker in one transaction. When that fails both stay, so a
// restart undoes the unfinished restore (the wait is still latched) and it
// can be done again; once it finished, a restart never undoes the live
// records, and a marker left without a wait (an older version's failed
// clear) is only dropped.
func TestRestoreClearFailsThenRestart(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled"}, map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	att, _ := svc.Attention(ctx)
	if !att.CanRestore {
		t.Fatalf("attention: %+v", att)
	}
	// Ending the wait fails.
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_end BEFORE UPDATE ON settings WHEN NEW.key = 's3.attention' AND NEW.value = ''
		BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err == nil {
		t.Fatal("finished although the wait couldn't be ended")
	}
	if mk := markerNow(t, svc); mk == nil || !waitingNow(t, svc) {
		t.Fatalf("marker %+v and wait %v must stay together", mk, waitingNow(t, svc))
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_end`); err != nil {
		t.Fatal(err)
	}
	// Restart: still waiting, so the unfinished restore is undone.
	svc2 := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc2.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	if empty, _ := svc2.recordsEmptyLocked(ctx); !empty || markerNow(t, svc2) != nil {
		t.Fatal("unfinished restore not undone")
	}
	// Done again, finished this time: no marker, no wait.
	att, _ = svc2.Attention(ctx)
	if _, err := svc2.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err != nil {
		t.Fatal(err)
	}
	if markerNow(t, svc2) != nil || waitingNow(t, svc2) {
		t.Fatal("marker or wait left after finishing")
	}
	// A marker an older version left behind (its clear failed, the wait
	// ended): the next run drops it and undoes nothing.
	svc2.mu.Lock()
	_ = svc2.saveMarkerLocked(ctx, markerFor([]restorePlan{{view: RestorableAccount{UserID: a.ID}, iam: s3.IAMUser(a.ID),
		keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}}}}, att.PlanDigest, "an-older-run"))
	svc2.mu.Unlock()
	svc3 := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc3.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 || markerNow(t, svc3) != nil {
		t.Fatalf("live records undone (keys %+v) or marker kept", k)
	}
	if rfs.keyStatus("HLAAAAAAAAAAAAAAAAAA") != "on" || rfs.userStatus(s3.IAMUser(a.ID)) != "enabled" {
		t.Fatalf("live key or user turned off:\n%s", rfs.log())
	}
}

// Low finding of earlier reviews: a restore finished but its marker
// survived; a later rollback brought back key K (revoked since, listed in
// the manifest and the marker) and a transient guard refusal latched a new
// wait. The marker is from an earlier wait: never used to "finish" a
// restore, so K isn't offered or turned on; the pass drops it without
// undoing alice's live records. The same marker written in this wait
// would be taken (the latch is what refuses it).
func TestOldMarkerRefusedAfterRollbackAndRefusal(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	a, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	_ = st.SaveSettings(ctx, Settings{Enabled: true, Pool: "tank", MaxBuckets: 100})
	_ = st.PutUser(ctx, a.ID, strings.Repeat("s", 40))
	_ = st.SetLimit(ctx, a.ID, 7<<30)
	_ = st.AddKey(ctx, Key{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"})
	rfs := newFakeRustFS(map[string]string{s3.IAMUser(a.ID): "enabled"},
		map[string]string{"HLAAAAAAAAAAAAAAAAAA": s3.IAMUser(a.ID), "HLKKKKKKKKKKKKKKKKKK": s3.IAMUser(a.ID)})
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}, {AccessKey: "HLKKKKKKKKKKKKKKKKKK", UserID: a.ID, Name: "revoked"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: statusCaller{s3.Status{On: true, Mounted: false, Active: "active"}}}
	if _, err := svc.Reconcile(ctx); !errors.Is(err, ErrUnsafe) || !waitingNow(t, svc) {
		t.Fatalf("guard: %v", err)
	}
	svc.Priv = manifestCaller{m: m}
	svc.mu.Lock()
	plan, err := svc.planLocked(ctx)
	svc.mu.Unlock()
	if err != nil || len(plan) != 1 || len(plan[0].keys) != 2 {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	digest := planDigest(plan)
	save := func(latch string) {
		mk := markerFor(plan, digest, "an-older-run")
		mk.Latch = latch
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if err := svc.saveMarkerLocked(ctx, mk); err != nil {
			t.Fatal(err)
		}
	}
	// Control: written in this wait, it would be finished.
	save(latchNow(t, svc))
	svc.attView.Store(nil)
	if att, _ := svc.Attention(ctx); !att.CanRestore {
		t.Fatal("the latch isn't what decides")
	}
	// Left from the earlier wait (and one from before latches were kept).
	for _, old := range []string{"an-earlier-wait", ""} {
		save(old)
		svc.attView.Store(nil)
		if att, err := svc.Attention(ctx); err != nil || att.CanRestore {
			t.Fatalf("latch %q: offered: %+v %v", old, att, err)
		}
		if _, err := svc.RestoreAccounts(ctx, ConfirmRestore, digest); err == nil {
			t.Fatalf("latch %q: restored with an old marker", old)
		}
		if rfs.keyStatus("HLKKKKKKKKKKKKKKKKKK") != "off" {
			t.Fatalf("revoked key turned on again:\n%s", rfs.log())
		}
	}
	// The next pass (another run) drops it and undoes nothing.
	svc2 := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m: m}}
	if _, err := svc2.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) {
		t.Fatal(err)
	}
	if markerNow(t, svc2) != nil {
		t.Fatal("old marker kept")
	}
	if u, _ := st.User(ctx, a.ID); u == nil || u.Limit != 7<<30 {
		t.Fatalf("alice's record undone: %+v", u)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 || rfs.keyStatus("HLKKKKKKKKKKKKKKKKKK") != "off" {
		t.Fatalf("keys %+v\n%s", k, rfs.log())
	}
	// CleanUp ends the wait and takes any marker with it.
	save(latchNow(t, svc2))
	if _, err := svc2.CleanUp(ctx, ConfirmCleanUp); err != nil || waitingNow(t, svc2) || markerNow(t, svc2) != nil {
		t.Fatalf("clean up: %v", err)
	}
	if rfs.keyStatus("HLKKKKKKKKKKKKKKKKKK") != "" {
		t.Fatalf("K not removed:\n%s", rfs.log())
	}
}

// Low finding of earlier reviews: A's directory object loses the name to
// B and comes back (AD's Recycle Bin keeps its objectGUID). Recording an
// anchor removes only the tombstone naming that anchor, so A isn't kept
// from S3 for good, while B (and A while B holds the row) never match the
// other's manifest entries.
func TestReturningObjectTombstones(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	us := &auth.Users{DB: db}
	row, _ := us.Create(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser, Password: "correct horse battery a"})
	st := &Store{DB: db}
	entry := func(anchor string) s3.ManifestUser {
		return s3.ManifestUser{ID: row.ID, Principal: `HOME\alice`, Domain: true, Anchor: anchor}
	}
	acct := func(anchor string) Account {
		return Account{ID: row.ID, Principal: `HOME\alice`, Domain: true, Anchor: anchor}
	}
	// handOver: the row passes from one object to another, which signs in.
	handOver := func(from, to string) []string {
		t.Helper()
		if _, err := db.ExecContext(ctx, TombstoneSQL, row.ID, from); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, AnchorRecordedSQL, row.ID, to); err != nil {
			t.Fatal(err)
		}
		p, err := st.Purged(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return p[row.ID]
	}
	// A -> B, B signs in: B has access, never A's entry.
	purged := handOver("guid-a", "guid-b")
	if len(purged) != 1 || purged[0] != "guid-a" || PurgedPending("guid-b", purged) {
		t.Fatalf("A->B: %v", purged)
	}
	if sameIdentity(acct("guid-b"), entry("guid-a"), purged) || !sameIdentity(acct("guid-b"), entry("guid-b"), purged) {
		t.Fatal("A->B: identity")
	}
	// B -> A (A came back with its objectGUID): A has access again and its
	// own entry matches; B's never does.
	purged = handOver("guid-b", "GUID-A")
	if len(purged) != 1 || purged[0] != "guid-b" || PurgedPending("guid-a", purged) {
		t.Fatalf("A->B->A: %v", purged)
	}
	if !sameIdentity(acct("guid-a"), entry("guid-a"), purged) || sameIdentity(acct("guid-a"), entry("guid-b"), purged) {
		t.Fatal("A->B->A: identity")
	}
	// Before anyone signs in after a hand-over, the row stays pending.
	if _, err := db.ExecContext(ctx, TombstoneSQL, row.ID, "guid-a"); err != nil {
		t.Fatal(err)
	}
	p, _ := st.Purged(ctx)
	if !PurgedPending("guid-a", p[row.ID]) || sameIdentity(acct("guid-a"), entry("guid-a"), p[row.ID]) {
		t.Fatal("non-interactive replace: not pending")
	}
	// An empty anchor never removes the tombstone of a row without one.
	if _, err := db.ExecContext(ctx, TombstoneSQL, row.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, AnchorRecordedSQL, row.ID, ""); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.Purged(ctx); len(p[row.ID]) != 3 {
		t.Fatalf("tombstones: %v", p[row.ID])
	}
}
