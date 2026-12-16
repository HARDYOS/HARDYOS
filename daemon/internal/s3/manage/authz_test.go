package manage

import (
	"context"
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

	// The removal direction runs even when the guard refuses (review of
	// #63, M1): an IAM user hardyd has no record of and a stray access key
	// under alice go; alice's recorded key and records stay; the endpoint
	// stays closed.
	var mu sync.Mutex
	var calls []string
	stray := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/rustfs/admin/v3/")+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/list-users"):
			_, _ = w.Write([]byte(`{"` + s3.IAMUser(a.ID) + `":{"status":"enabled"},"hl-u999":{"status":"enabled"}}`))
		case strings.HasSuffix(r.URL.Path, "/list-service-accounts"):
			_, _ = w.Write([]byte(`{"accounts":[{"accessKey":"HLAAAAAAAAAAAAAAAAAA"},{"accessKey":"HLBBBBBBBBBBBBBBBBBB"}]}`))
		case strings.HasPrefix(r.URL.Path, "/rustfs/admin/"):
			_, _ = w.Write([]byte("{}"))
		default:
			_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
		}
	}))
	defer stray.Close()
	svc := &Service{Store: st, Accounts: accts, Endpoint: stray.URL, Priv: statusCaller{s3.Status{On: true, Mounted: false, Active: "active"}}}
	svc.ready.Store(true)
	res, err := svc.Reconcile(ctx)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatal(err)
	}
	if svc.Ready() {
		t.Fatal("ready after a guard refusal")
	}
	got := strings.Join(calls, "\n")
	if !strings.Contains(got, "DELETE remove-user?accessKey=hl-u999") || !strings.Contains(got, "DELETE delete-service-accounts?accessKey=HLBBBBBBBBBBBBBBBBBB") ||
		strings.Contains(got, "accessKey=HLAAAAAAAAAAAAAAAAAA") || strings.Contains(got, "remove-user?accessKey="+s3.IAMUser(a.ID)) {
		t.Fatalf("calls:\n%s", got)
	}
	if res == nil || res.RemovedUsers != 1 || res.RemovedKeys != 1 {
		t.Fatalf("%+v", res)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 {
		t.Fatal("a key record was dropped")
	}
}

// manifestCaller is root for the rebuild test: running and mounted, and
// the dataset's manifest.
type manifestCaller struct{ m s3.Manifest }

func (c manifestCaller) Call(_ context.Context, op string, _, out any) error {
	switch op {
	case s3.OpStatus:
		*out.(*s3.Status) = s3.Status{On: true, Mounted: true, Active: "active"}
	case s3.OpManifestRead:
		*out.(*s3.Manifest) = c.m
	case s3.OpManifest:
	default:
		return errors.New("not in the test: " + op)
	}
	return nil
}

// A restore onto a fresh install (review of #63, L6): the IAM user of an
// account the manifest names (same id and principal) gets its records
// back with its access keys instead of being removed; one whose principal
// doesn't match goes.
func TestReconcileRebuildsFromManifest(t *testing.T) {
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
	var mu sync.Mutex
	var calls []string
	rfs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/rustfs/admin/v3/")+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/list-users"):
			_, _ = w.Write([]byte(`{"` + s3.IAMUser(a.ID) + `":{"status":"enabled"},"` + s3.IAMUser(b.ID) + `":{"status":"enabled"}}`))
		case strings.HasSuffix(r.URL.Path, "/list-service-accounts") && r.URL.Query().Get("user") == s3.IAMUser(a.ID):
			_, _ = w.Write([]byte(`{"accounts":[{"accessKey":"HLAAAAAAAAAAAAAAAAAA"}]}`))
		case strings.HasPrefix(r.URL.Path, "/rustfs/admin/"):
			_, _ = w.Write([]byte("{}"))
		default:
			_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
		}
	}))
	defer rfs.Close()
	m := s3.Manifest{Format: 1, Users: []s3.ManifestUser{{ID: a.ID, Principal: "alice", Limit: 5 << 30}, {ID: b.ID, Principal: "someone-else", Limit: -1}},
		Keys: []s3.ManifestKey{{AccessKey: "HLAAAAAAAAAAAAAAAAAA", UserID: a.ID, Name: "laptop"}}}
	accts := &fakeAccounts{m: map[int64]Account{a.ID: {ID: a.ID, Username: "alice", Principal: "alice", Active: true}, b.ID: {ID: b.ID, Username: "bob", Principal: "bob", Active: true}}}
	svc := &Service{Store: st, Accounts: accts, Endpoint: rfs.URL, Priv: manifestCaller{m}}
	res, err := svc.Reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rebuilt != 1 || res.RemovedUsers != 1 || res.RemovedKeys != 0 {
		t.Fatalf("%+v", res)
	}
	u, err := st.User(ctx, a.ID)
	if err != nil || u.Limit != 5<<30 || u.Secret == "" {
		t.Fatalf("alice's record: %+v %v", u, err)
	}
	if k, _ := st.Keys(ctx, a.ID); len(k) != 1 || k[0].Name != "laptop" {
		t.Fatalf("alice's keys: %+v", k)
	}
	got := strings.Join(calls, "\n")
	if strings.Contains(got, "remove-user?accessKey="+s3.IAMUser(a.ID)) || !strings.Contains(got, "remove-user?accessKey="+s3.IAMUser(b.ID)) {
		t.Fatalf("calls:\n%s", got)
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
