package manage

// End to end against the real RustFS (CI job "S3 storage (RustFS)"):
//
//   HARDYOS_S3_INTEGRATION=zfs  root, with the pinned RustFS installed at
//     /usr/lib/hardyos/rustfs, its unit and user installed, and a ZFS
//     pool named by HARDYOS_S3_POOL (file-backed in CI): the real
//     s3.Root makes the dataset and runs the unit; the restore test rolls
//     the whole dataset back to a snapshot.
//   HARDYOS_S3_RUSTFS=<path to the binary>  any user: RustFS is started
//     here on a temp folder (no dataset, no restore test).
//
// A real S3 client is used for what people do with keys: the aws CLI
// when it's installed (CI), else this package's own client.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"github.com/hardyos/hardyos/daemon/internal/store"
	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

// fakeAccounts is a mutable account list.
type fakeAccounts struct {
	mu sync.Mutex
	m  map[int64]Account
}

func (f *fakeAccounts) List(context.Context) ([]Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Account
	for _, a := range f.m {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeAccounts) set(a Account) {
	f.mu.Lock()
	f.m[a.ID] = a
	f.mu.Unlock()
}

// rootCaller calls s3.Root in process (the priv socket's place).
type rootCaller struct{ r *s3.Root }

func (c rootCaller) Call(ctx context.Context, op string, args, out any) error {
	b, _ := json.Marshal(args)
	var res any
	var err error
	switch op {
	case s3.OpApply:
		var a s3.ApplyArgs
		_ = json.Unmarshal(b, &a)
		res, err = c.r.Apply(ctx, a)
	case s3.OpStop:
		err = c.r.Stop(ctx)
	case s3.OpStatus:
		res, err = c.r.Status(ctx)
	case s3.OpManifest:
		var a s3.ManifestArgs
		_ = json.Unmarshal(b, &a)
		err = c.r.WriteManifest(ctx, a)
	case s3.OpManifestRead:
		res, err = c.r.Manifest(ctx)
	case s3.OpSnapshot:
		var a s3.SnapshotArgs
		_ = json.Unmarshal(b, &a)
		res, err = c.r.TakeSnapshot(ctx, a)
	case s3.OpRollback:
		var a s3.SnapshotArgs
		_ = json.Unmarshal(b, &a)
		var kept string
		kept, err = c.r.Rollback(ctx, a)
		res = map[string]string{"kept": kept}
	default:
		return fmt.Errorf("op %s not in the test", op)
	}
	if err != nil || out == nil {
		return err
	}
	rb, _ := json.Marshal(res)
	return json.Unmarshal(rb, out)
}

// procCaller runs a RustFS process directly (no root, no dataset).
type procCaller struct {
	bin, dir string
	cmd      *exec.Cmd
	manifest []byte
}

func (c *procCaller) Call(ctx context.Context, op string, args, out any) error {
	switch op {
	case s3.OpApply:
		if c.cmd != nil {
			return nil
		}
		b, _ := json.Marshal(args)
		var a s3.ApplyArgs
		_ = json.Unmarshal(b, &a)
		cmd := exec.Command(c.bin, "server", filepath.Join(c.dir, "data"))
		cmd.Env = append(os.Environ(), "RUSTFS_ADDRESS="+s3.InternalAddr, "RUSTFS_ACCESS_KEY="+a.Root.AccessKey, "RUSTFS_SECRET_KEY="+a.Root.SecretKey,
			"RUSTFS_CONSOLE_ENABLE=false")
		logf, _ := os.Create(filepath.Join(c.dir, "rustfs.log"))
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := os.MkdirAll(filepath.Join(c.dir, "data"), 0o700); err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		c.cmd = cmd
		return nil
	case s3.OpManifest:
		b, _ := json.Marshal(args)
		c.manifest = b
		return nil
	case s3.OpStatus:
		if out != nil {
			b, _ := json.Marshal(s3.Status{On: true, Active: "active", Mounted: true})
			return json.Unmarshal(b, out)
		}
		return nil
	case s3.OpStop:
		return nil
	case s3.OpManifestRead:
		return errors.New("no manifest without a dataset")
	}
	return fmt.Errorf("op %s not in the test", op)
}

type rig struct {
	t     *testing.T
	ctx   context.Context
	svc   *Service
	accts *fakeAccounts
	users map[string]int64
	zfs   bool
	pool  string
	aws   string
}

func newRig(t *testing.T) *rig {
	mode := os.Getenv("HARDYOS_S3_INTEGRATION")
	bin := os.Getenv("HARDYOS_S3_RUSTFS")
	if mode != "zfs" && bin == "" {
		t.Skip("set HARDYOS_S3_INTEGRATION=zfs (root, CI) or HARDYOS_S3_RUSTFS=<binary>")
	}
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	g := &rig{t: t, ctx: ctx, accts: &fakeAccounts{m: map[int64]Account{}}, users: map[string]int64{}}
	var caller s3.Caller
	if mode == "zfs" {
		g.zfs = true
		g.pool = os.Getenv("HARDYOS_S3_POOL")
		if g.pool == "" {
			g.pool = "tank"
		}
		caller = rootCaller{r: &s3.Root{Runner: sysexec.Exec{}, StateFile: filepath.Join(dir, "root", "s3.json")}}
	} else {
		pc := &procCaller{bin: bin, dir: dir}
		t.Cleanup(func() {
			if pc.cmd != nil {
				_ = pc.cmd.Process.Kill()
				_ = pc.cmd.Wait()
			}
		})
		caller = pc
	}
	g.svc = &Service{Store: &Store{DB: db}, Priv: caller, Accounts: g.accts}
	if p, err := exec.LookPath("aws"); err == nil {
		g.aws = p
	}
	us := &auth.Users{DB: db}
	for _, n := range []string{"alice", "bob", "carol", "dave"} {
		u, err := us.Create(ctx, auth.NewUser{Username: n, Role: auth.RoleUser, Password: "correct horse battery " + n})
		if err != nil {
			t.Fatal(err)
		}
		g.users[n] = u.ID
		g.accts.set(Account{ID: u.ID, Username: n, Principal: n, Active: true})
	}
	// carol is in the family group (a domain group, as shares name them).
	a := g.accts.m[g.users["carol"]]
	a.Groups = []string{`HOME\Family`}
	g.accts.set(a)
	st := Settings{Enabled: true, Pool: g.pool, Snapshots: true}
	if !g.zfs {
		st.Pool = "tank"
	}
	if _, err := g.svc.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	if g.svc.Ready() {
		t.Fatal("ready before a reconcile")
	}
	if _, err := g.svc.Reconcile(ctx); err != nil || !g.svc.Ready() {
		t.Fatalf("first reconcile: %v (ready %v)", err, g.svc.Ready())
	}
	if g.zfs {
		t.Cleanup(func() { _ = g.svc.Disable(context.Background()) })
	}
	return g
}

func (g *rig) id(n string) int64 { return g.users[n] }

// client runs S3 operations with an access key the way a person's tool
// would: the aws CLI when there is one.
func (g *rig) put(c s3.Creds, bucket, key string, data []byte) error {
	if g.aws != "" {
		f := filepath.Join(g.t.TempDir(), "up")
		_ = os.WriteFile(f, data, 0o600)
		return g.awsRun(c, "s3api", "put-object", "--bucket", bucket, "--key", key, "--body", f)
	}
	return g.svc.client(c).Put(g.ctx, bucket, key, bytes.NewReader(data), int64(len(data)), "")
}

func (g *rig) get(c s3.Creds, bucket, key string) ([]byte, error) {
	if g.aws != "" {
		f := filepath.Join(g.t.TempDir(), "down")
		if err := g.awsRun(c, "s3api", "get-object", "--bucket", bucket, "--key", key, f); err != nil {
			return nil, err
		}
		return os.ReadFile(f)
	}
	res, err := g.svc.client(c).Get(g.ctx, bucket, key, "")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var b bytes.Buffer
	_, err = b.ReadFrom(res.Body)
	return b.Bytes(), err
}

func (g *rig) list(c s3.Creds, bucket string) error {
	if g.aws != "" {
		return g.awsRun(c, "s3api", "list-objects-v2", "--bucket", bucket)
	}
	_, err := g.svc.client(c).List(g.ctx, bucket, "", "", "", 10)
	return err
}

func (g *rig) awsRun(c s3.Creds, args ...string) error {
	cmd := exec.Command(g.aws, append([]string{"--endpoint-url", "http://" + s3.InternalAddr, "--region", s3.Region}, args...)...)
	cmd.Env = append(os.Environ(), "AWS_ACCESS_KEY_ID="+c.AccessKey, "AWS_SECRET_ACCESS_KEY="+c.SecretKey, "AWS_MAX_ATTEMPTS=1",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_REQUEST_CHECKSUM_CALCULATION=when_required", "AWS_RESPONSE_CHECKSUM_VALIDATION=when_required")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("aws %s: %v: %s", strings.Join(args[:2], " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func denied(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "AccessDenied") || strings.Contains(s, "InvalidAccessKeyId") || strings.Contains(s, "403") ||
		strings.Contains(s, "check key failed") || strings.Contains(s, "InvalidRequest")
}

// eventually retries f (RustFS applies some IAM changes asynchronously).
func eventually(t *testing.T, what string, f func() error) {
	t.Helper()
	var err error
	for i := 0; i < 40; i++ {
		if err = f(); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s: %v", what, err)
}

func TestRustFSIntegration(t *testing.T) {
	g := newRig(t)
	ctx := g.ctx
	alice, bob, carol, dave := g.id("alice"), g.id("bob"), g.id("carol"), g.id("dave")

	// Buckets and keys.
	if err := g.svc.CreateBucket(ctx, alice, "alice-photos"); err != nil {
		t.Fatal(err)
	}
	if err := g.svc.CreateBucket(ctx, bob, "alice-photos"); !errors.Is(err, ErrExists) {
		t.Fatalf("taken name: %v", err)
	}
	if err := g.svc.CreateBucket(ctx, bob, "bob-docs"); err != nil {
		t.Fatal(err)
	}
	_, ak, err := g.svc.CreateKey(ctx, alice, "laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, bk, err := g.svc.CreateKey(ctx, bob, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "alice puts", func() error { return g.put(ak, "alice-photos", "2026/cat.jpg", []byte("meow")) })
	got, err := g.get(ak, "alice-photos", "2026/cat.jpg")
	if err != nil || string(got) != "meow" {
		t.Fatalf("alice gets: %q %v", got, err)
	}

	// Cross-user denial: bob can't read, list or write alice's bucket.
	if _, err := g.get(bk, "alice-photos", "2026/cat.jpg"); !denied(err) {
		t.Fatalf("bob read alice's object: %v", err)
	}
	if err := g.list(bk, "alice-photos"); !denied(err) {
		t.Fatalf("bob listed alice's bucket: %v", err)
	}
	if err := g.put(bk, "alice-photos", "x", []byte("x")); !denied(err) {
		t.Fatalf("bob wrote alice's bucket: %v", err)
	}
	// Nobody may create buckets or set bucket policies with a key.
	if err := g.svc.client(bk).CreateBucket(ctx, "bob-sneaky"); !denied(err) {
		t.Fatalf("bob made a bucket with his key: %v", err)
	}
	// ListBuckets with a key lists only what that person may use: RustFS
	// filters it by the policy, which never allows ListAllMyBuckets
	// (decision 584).
	if names, err := g.svc.client(bk).ListBuckets(ctx); err != nil || len(names) != 1 || names[0] != "bob-docs" {
		t.Fatalf("bob's bucket list: %v %v", names, err)
	}

	// Sharing: read-only with bob, read-write with the family group.
	if err := g.svc.SetShares(ctx, bob, "alice-photos", nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob shared alice's bucket: %v", err)
	}
	shares := []Share{
		{Principal: s3.Principal{Kind: "user", Name: "bob"}, Access: s3.ReadOnly},
		{Principal: s3.Principal{Kind: "group", Name: `HOME\Family`}, Access: s3.ReadWrite},
	}
	if err := g.svc.SetShares(ctx, alice, "alice-photos", shares); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob reads the shared bucket", func() error {
		b, err := g.get(bk, "alice-photos", "2026/cat.jpg")
		if err == nil && string(b) != "meow" {
			return fmt.Errorf("got %q", b)
		}
		return err
	})
	if err := g.put(bk, "alice-photos", "bob.txt", []byte("x")); !denied(err) {
		t.Fatalf("read-only share wrote: %v", err)
	}
	_, ck, err := g.svc.CreateKey(ctx, carol, "nas", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "carol (group) writes", func() error { return g.put(ck, "alice-photos", "carol.txt", []byte("hi")) })
	// dave, outside every share, sees nothing.
	_, dk, err := g.svc.CreateKey(ctx, dave, "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.list(dk, "alice-photos"); !denied(err) {
		t.Fatalf("dave listed: %v", err)
	}
	v, err := g.svc.Visible(ctx, dave, false)
	if err != nil || len(v) != 0 {
		t.Fatalf("dave sees %+v %v", v, err)
	}
	// Taking the share away works at once.
	if err := g.svc.SetShares(ctx, alice, "alice-photos", shares[1:]); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob loses the share", func() error {
		if _, err := g.get(bk, "alice-photos", "2026/cat.jpg"); !denied(err) {
			return fmt.Errorf("still allowed: %v", err)
		}
		return nil
	})

	// Revoking a key takes effect at once.
	k2, ak2, err := g.svc.CreateKey(ctx, alice, "old desktop", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "second key works", func() error { return g.list(ak2, "alice-photos") })
	// A key turned off (what a reconcile does to keys it doesn't know)
	// is refused while its IAM user stays enabled, and works again when
	// turned on (third review of #63, L-6).
	rc := g.svc.client(mustRoot(t, g))
	if err := rc.SetServiceAccountStatus(ctx, k2.AccessKey, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a turned-off key is refused", func() error {
		if err := g.list(ak2, "alice-photos"); !denied(err) {
			return fmt.Errorf("still works: %v", err)
		}
		return nil
	})
	if err := g.list(ak, "alice-photos"); err != nil {
		t.Fatalf("the parent's other key stopped: %v", err)
	}
	if err := rc.SetServiceAccountStatus(ctx, k2.AccessKey, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the key turned on again works", func() error { return g.list(ak2, "alice-photos") })
	if _, err := g.svc.RevokeKey(ctx, bob, k2.AccessKey); !errors.Is(err, ErrNoKey) {
		t.Fatalf("bob revoked alice's key: %v", err)
	}
	if _, err := g.svc.RevokeKey(ctx, alice, k2.AccessKey); err != nil {
		t.Fatal(err)
	}
	if err := g.list(ak2, "alice-photos"); !denied(err) {
		t.Fatalf("revoked key still works: %v", err)
	}
	// An expiring key stops working.
	soon := time.Now().Add(70 * time.Second)
	_, ek, err := g.svc.CreateKey(ctx, alice, "temporary", &soon)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "expiring key works first", func() error { return g.list(ek, "alice-photos") })

	// Presigned links: work, then expire.
	ac, _, err := g.svc.Resolve(ctx, alice, "alice-photos", "read")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://" + s3.InternalAddr + "/alice-photos/2026/cat.jpg")
	link, err := s3.Presign(http.MethodGet, u, ac.Creds, time.Now(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if code := httpGet(t, link); code != 200 {
		t.Fatalf("presigned link: %d", code)
	}
	time.Sleep(5 * time.Second)
	if code := httpGet(t, link); code != 403 {
		t.Fatalf("expired presigned link: %d", code)
	}
	// Revoking all links (a new secret) ends unexpired ones too.
	link2, _ := s3.Presign(http.MethodGet, u, ac.Creds, time.Now(), time.Hour)
	if code := httpGet(t, link2); code != 200 {
		t.Fatalf("second link: %d", code)
	}
	if err := g.svc.RotateSecret(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if code := httpGet(t, link2); code != 403 {
		t.Fatalf("link after revoking all: %d", code)
	}
	// Anonymous requests are refused by RustFS too.
	if code := httpGet(t, u.String()); code != 403 {
		t.Fatalf("anonymous: %d", code)
	}

	// Quota: a 1 MiB limit for bob; his bucket takes what fits, then no more.
	if err := g.svc.SetLimit(ctx, bob, 1<<20); err != nil {
		t.Fatal(err)
	}
	q, err := g.svc.client(mustRoot(t, g)).BucketQuota(ctx, "bob-docs")
	if err != nil || q != 1<<20 {
		t.Fatalf("bob-docs quota %d %v", q, err)
	}
	eventually(t, "bob fills his bucket", func() error { return g.put(bk, "bob-docs", "half", make([]byte, 600<<10)) })
	err = g.put(bk, "bob-docs", "more", make([]byte, 600<<10))
	for i := 0; i < 20 && err != nil && strings.Contains(err.Error(), "SlowDown"); i++ {
		time.Sleep(200 * time.Millisecond)
		err = g.put(bk, "bob-docs", "more", make([]byte, 600<<10))
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "quota") {
		t.Fatalf("over the limit: %v", err)
	}
	// A second bucket shares the same limit (many buckets don't multiply it).
	if err := g.svc.CreateBucket(ctx, bob, "bob-more"); err != nil {
		t.Fatal(err)
	}
	q2, _ := g.svc.client(mustRoot(t, g)).BucketQuota(ctx, "bob-more")
	if q2 <= 0 || q2 > 1<<20 {
		t.Fatalf("bob-more quota %d", q2)
	}
	// Raising the limit lets more in.
	if err := g.svc.SetLimit(ctx, bob, 8<<20); err != nil {
		t.Fatal(err)
	}
	eventually(t, "after raising the limit", func() error { return g.put(bk, "bob-docs", "more", make([]byte, 600<<10)) })

	// Turning an account off stops its keys; on again, they work.
	g.accts.set(Account{ID: dave, Username: "dave", Principal: "dave", Active: false})
	if err := g.svc.Sync(ctx, dave); err != nil {
		t.Fatal(err)
	}
	if err := g.svc.CreateBucket(ctx, alice, "family-share"); err != nil {
		t.Fatal(err)
	}
	if err := g.svc.SetShares(ctx, alice, "family-share", []Share{{Principal: s3.Principal{Kind: "user", Name: "dave"}, Access: s3.ReadWrite}}); err != nil {
		t.Fatal(err)
	}
	if err := g.list(dk, "family-share"); !denied(err) {
		t.Fatalf("turned-off account's key: %v", err)
	}
	g.accts.set(Account{ID: dave, Username: "dave", Principal: "dave", Active: true})
	if err := g.svc.Sync(ctx, dave); err != nil {
		t.Fatal(err)
	}
	eventually(t, "account on again", func() error { return g.list(dk, "family-share") })
	// Deleting an account: its row goes (cascade), its IAM user and keys
	// with it at once, its buckets stay without an owner.
	if err := g.svc.CreateBucket(ctx, dave, "dave-stuff"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.Store.DB.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, dave); err != nil {
		t.Fatal(err)
	}
	g.accts.mu.Lock()
	delete(g.accts.m, dave)
	g.accts.mu.Unlock()
	if err := g.svc.Sync(ctx, dave); err != nil {
		t.Fatal(err)
	}
	if err := g.list(dk, "family-share"); !denied(err) {
		t.Fatalf("deleted account's key: %v", err)
	}
	b, err := g.svc.Store.Bucket(ctx, "dave-stuff")
	if err != nil || b.OwnerID != 0 {
		t.Fatalf("orphan: %+v %v", b, err)
	}

	// Deleting needs the name typed; a full bucket needs force.
	if err := g.svc.DeleteBucket(ctx, alice, "alice-photos", "alice-photo", false); err == nil {
		t.Fatal("deleted without the right confirmation")
	}
	if err := g.svc.DeleteBucket(ctx, alice, "alice-photos", "alice-photos", false); err == nil || !s3.IsInvalid(err) {
		t.Fatalf("non-empty bucket deleted without force: %v", err)
	}

	// A person's key can't use RustFS's administration (explicit deny,
	// review of #63, H2), not even directly on RustFS.
	if _, err := g.svc.client(ak).ListUsers(ctx); err == nil {
		t.Fatal("a person's key listed IAM users")
	}

	// Reconcile: a stray access key made behind hardyd's back goes.
	root := g.svc.client(mustRoot(t, g))
	stray := s3.NewAccessKey()
	if err := root.AddServiceAccount(ctx, s3.IAMUser(alice), stray, "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	res, err := g.svc.Reconcile(ctx)
	if err != nil || res.RemovedKeys != 1 {
		t.Fatalf("reconcile: %+v %v", res, err)
	}

	if g.zfs {
		restoreTest(t, g, ak)
	}

	// The expiring key, by now.
	if d := time.Until(soon); d > 0 {
		time.Sleep(d + 2*time.Second)
	}
	if err := g.list(ek, "alice-photos"); !denied(err) {
		t.Fatalf("expired key still works: %v", err)
	}
}

func mustRoot(t *testing.T, g *rig) s3.Creds {
	c, err := g.svc.Store.RootCreds(g.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func httpGet(t *testing.T, u string) int {
	t.Helper()
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// restoreTest: a snapshot of the whole dataset, changes after it, then a
// rollback. Everything from the snapshot is usable again (objects, IAM,
// keys, shares), and what came later is gone from RustFS and hardyd's
// records alike.
func restoreTest(t *testing.T, g *rig, ak s3.Creds) {
	ctx := g.ctx
	alice, carol := g.id("alice"), g.id("carol")
	var snap s3.Snapshot
	// The manifest is in the snapshot.
	if _, err := g.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	// A key that exists in the snapshot and is revoked after it.
	rk, revoked, err := g.svc.CreateKey(ctx, alice, "revoked after the snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the key revoked later", func() error { return g.list(revoked, "alice-photos") })
	if _, err := g.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g.svc.Priv.Call(ctx, s3.OpSnapshot, s3.SnapshotArgs{Name: "hardyos-manual-test"}, &snap); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.RevokeKey(ctx, alice, rk.AccessKey); err != nil {
		t.Fatal(err)
	}
	// After the snapshot: a new key, a new bucket, an object.
	_, late, err := g.svc.CreateKey(ctx, alice, "after the snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.svc.CreateBucket(ctx, alice, "late-bucket"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "late object", func() error { return g.put(ak, "alice-photos", "late.txt", []byte("late")) })
	var out map[string]string
	if err := g.svc.Priv.Call(ctx, s3.OpRollback, s3.SnapshotArgs{Name: "hardyos-manual-test", Confirm: "hardyos-manual-test"}, &out); err != nil {
		t.Fatal(err)
	}
	if out["kept"] == "" {
		t.Fatalf("rollback kept nothing: %+v", out)
	}
	t.Cleanup(func() {
		_, _ = sysexec.Output(context.Background(), sysexec.Exec{}, "zfs", "destroy", "-r", out["kept"])
	})
	// RustFS stays stopped (held) until hardyd starts it and brings it in
	// step (review of #63, M1).
	if st, err := g.svc.Status(ctx); err != nil || !st.Held || st.Active == "active" {
		t.Fatalf("after the rollback: %+v %v", st, err)
	}
	res, err := g.svc.Resume(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !g.svc.Ready() {
		t.Fatalf("not ready after resuming: %+v", res)
	}
	if err := g.list(revoked, "alice-photos"); !denied(err) {
		t.Fatalf("a key revoked after the snapshot works again after the rollback: %v", err)
	}
	if res.DroppedKeys < 1 || res.DroppedBuckets < 1 {
		t.Fatalf("records of what came later weren't dropped: %+v", res)
	}
	// Usable again: alice's key from before, her object, carol's share.
	eventually(t, "alice's key after the restore", func() error {
		b, err := g.get(ak, "alice-photos", "2026/cat.jpg")
		if err == nil && string(b) != "meow" {
			return fmt.Errorf("got %q", b)
		}
		return err
	})
	if _, err := g.get(ak, "alice-photos", "late.txt"); err == nil {
		t.Fatal("an object from after the snapshot is back")
	}
	if err := g.list(late, "alice-photos"); !denied(err) {
		t.Fatalf("a key from after the snapshot works: %v", err)
	}
	keys, _ := g.svc.Store.Keys(ctx, carol)
	if len(keys) != 1 {
		t.Fatalf("carol's keys: %+v", keys)
	}
	if _, err := g.svc.Store.Bucket(ctx, "late-bucket"); err == nil {
		t.Fatal("late bucket still recorded")
	}
	// The manifest came back with the dataset.
	mp, err := sysexec.Output(ctx, sysexec.Exec{}, "zfs", "get", "-H", "-o", "value", "mountpoint", g.pool+"/s3")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s3.ReadManifest(strings.TrimSpace(string(mp)))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range m.Buckets {
		if b.Name == "alice-photos" && b.Owner == alice && len(b.Shares) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("manifest: %+v", m)
	}
	// Adopt takes ownership back from the manifest for buckets the
	// records lost.
	if _, err := g.svc.Store.DB.ExecContext(ctx, `UPDATE s3_buckets SET owner_id = NULL WHERE name = 'alice-photos'`); err != nil {
		t.Fatal(err)
	}
	if n, err := g.svc.Adopt(ctx, m); err != nil || n != 1 {
		t.Fatalf("adopt: %d %v", n, err)
	}
	// A restore onto a fresh install (re-review of #63, M-2/M-3): every S3
	// record is gone. Nothing is deleted or adopted on its own: RustFS's
	// accounts are turned off and the endpoint stays closed until an
	// administrator restores them with the typed confirmation; then the
	// earlier keys work again.
	before, _ := g.svc.Store.Keys(ctx, carol)
	aliceKeys, _ := g.svc.Store.Keys(ctx, alice)
	for _, q := range []string{`DELETE FROM s3_keys`, `DELETE FROM s3_users`} {
		if _, err := g.svc.Store.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.svc.Reconcile(ctx); !errors.Is(err, ErrNeedsAdmin) || g.svc.Ready() {
		t.Fatalf("records gone: %v (ready %v)", err, g.svc.Ready())
	}
	eventually(t, "alice's key turned off", func() error {
		if err := g.list(ak, "alice-photos"); !denied(err) {
			return fmt.Errorf("still works: %v", err)
		}
		return nil
	})
	att, err := g.svc.Attention(ctx)
	if err != nil || !att.CanRestore || len(att.Restorable) < 2 {
		t.Fatalf("attention: %+v %v", att, err)
	}
	if _, err := g.svc.RestoreAccounts(ctx, ConfirmRestore, att.PlanDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.Reconcile(ctx); err != nil || !g.svc.Ready() {
		t.Fatalf("after restoring: %v", err)
	}
	after, _ := g.svc.Store.Keys(ctx, carol)
	if len(after) != len(before) || len(after) == 0 || after[0].AccessKey != before[0].AccessKey {
		t.Fatalf("carol's keys: %+v, were %+v", after, before)
	}
	if got, _ := g.svc.Store.Keys(ctx, alice); len(got) != len(aliceKeys) {
		t.Fatalf("alice's keys: %+v, were %+v", got, aliceKeys)
	}
	eventually(t, "alice's key after restoring the accounts", func() error { return g.list(ak, "alice-photos") })
}
