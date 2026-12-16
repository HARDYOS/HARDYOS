package s3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hardyos/hardyos/daemon/internal/ports"
	"github.com/hardyos/hardyos/daemon/internal/rootfile"
	"github.com/hardyos/hardyos/daemon/internal/sysexec"
	"github.com/hardyos/hardyos/daemon/internal/zfs"
)

// Root's side of S3 storage (hardyd-priv, decisions 580-581, 587): the
// dataset <pool>/s3, RustFS's unit, its settings and credentials, and the
// dataset's snapshots. hardyd sends what it wants (ApplyArgs) and root
// checks it again; root never runs anything a request names.

// Operations.
const (
	OpApply          = "s3.apply"
	OpStop           = "s3.stop"
	OpStatus         = "s3.status"
	OpManifest       = "s3.manifest"
	OpManifestRead   = "s3.manifest.read"
	OpSnapshot       = "s3.snapshot"
	OpSnapshots      = "s3.snapshots"
	OpSnapshotDelete = "s3.snapshot.delete"
	OpRollback       = "s3.rollback"
)

// Fixed names.
const (
	// Unit is RustFS's systemd unit (packaging/systemd).
	Unit = "hardyos-rustfs.service"
	// SystemUser runs RustFS.
	SystemUser = "hardyos-s3"
	// Binary is the pinned RustFS (os/live/config/hooks/normal/0170-rustfs.hook.chroot).
	Binary = "/usr/lib/hardyos/rustfs"
	// RunDir holds what the unit reads: rustfs.env and the credentials.
	RunDir = "/run/hardyos-s3"
	// PropS3 marks the dataset as HardlineOS's.
	PropS3 = "org.hardyos:s3"
	// DataDir is RustFS's volume inside the dataset; MetaDir is
	// HardlineOS's own (the manifest), next to it so RustFS never sees it
	// as a bucket.
	DataDir = "data"
	MetaDir = "hardyos"
	// ManifestName is the manifest's file name in MetaDir.
	ManifestName = "manifest.json"
)

// InternalAddr is where RustFS listens: loopback only (decision 584).
var InternalAddr = "127.0.0.1:" + strconv.Itoa(ports.S3Internal)

// ErrNotSetUp: S3 storage isn't turned on here.
var ErrNotSetUp = errors.New("S3 storage isn't turned on")

// ApplyArgs is what hardyd wants running.
type ApplyArgs struct {
	Pool string `json:"pool"`
	// QuotaBytes is the dataset's refquota (0: none).
	QuotaBytes int64 `json:"quotaBytes"`
	// Root is RustFS's root account (made by hardyd, never shown).
	Root Creds `json:"root"`
	// There are no virtual-host names: RustFS is never given
	// RUSTFS_SERVER_DOMAINS, so it only ever reads path-style requests
	// (security re-review of #63, H-1).
}

var (
	rootKeyRE    = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)
	rootSecretRE = regexp.MustCompile(`^[A-Za-z0-9+/=]{32,128}$`)
)

// Check validates ApplyArgs (in root and in hardyd).
func (a ApplyArgs) Check() error {
	if err := zfs.ValidPoolName(a.Pool); err != nil || a.Pool == "rpool" {
		return invalid("choose a data pool for S3 storage")
	}
	if a.QuotaBytes < 0 {
		return invalid("the storage limit can't be negative")
	}
	if a.QuotaBytes > 0 && a.QuotaBytes < 1<<30 {
		return invalid("the storage limit is at least 1 GiB")
	}
	if !rootKeyRE.MatchString(a.Root.AccessKey) || !rootSecretRE.MatchString(a.Root.SecretKey) {
		return invalid("bad root credentials")
	}
	return nil
}

// Status is what root sees.
type Status struct {
	// On: hardyd asked for S3 storage (root remembers it).
	On      bool   `json:"on"`
	Pool    string `json:"pool"`
	Dataset string `json:"dataset"`
	// Active is the unit's state ("active", "failed", "inactive", ...).
	Active  string `json:"active"`
	Mounted bool   `json:"mounted"`
	// Used, Quota and Available are the dataset's bytes (refquota; 0: none).
	Used      int64 `json:"used"`
	Quota     int64 `json:"quota"`
	Available int64 `json:"available"`
	// SnapshotBytes is what the dataset's snapshots hold.
	SnapshotBytes int64 `json:"snapshotBytes"`
	// Held: the data was replaced (a rollback or a restore) and RustFS
	// stays stopped until hardyd applies the setup again, so the restored
	// IAM state (access keys revoked since) is never served before hardyd
	// has brought it in step (security review of #63, M1).
	Held bool `json:"held"`
	// HeldReason is why: "replaced", "restore-undone" (a restore failed
	// and the data from before it was put back) or "restore-failed" (it
	// couldn't be put back: hardyd doesn't start RustFS on its own then).
	HeldReason string `json:"heldReason,omitempty"`
}

// Root runs RustFS. It lives in hardyd-priv.
type Root struct {
	Runner sysexec.Runner
	Log    *slog.Logger
	// StateFile keeps the last applied setup (with the root credentials)
	// so RustFS comes back after a restart or an update (default
	// rootfile.RootStateDir/s3.json, root only).
	StateFile string
	// RunDir replaces RunDir (tests).
	RunDir string
	// DropInDir replaces the unit's runtime drop-in folder (tests).
	DropInDir string
	// Hooks for tests; the defaults are the real ones.
	Write      func(path string, data []byte, mode os.FileMode) error
	LookupUser func(name string) (uid, gid int, err error)
	// Prepare makes the dataset's folders (default: real chown/chmod).
	Prepare func(mountpoint string, uid, gid int) error
	Now     func() time.Time

	mu sync.Mutex
}

func (r *Root) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func (r *Root) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Root) stateFile() string {
	if r.StateFile != "" {
		return r.StateFile
	}
	return filepath.Join(rootfile.RootStateDir, "s3.json")
}

// heldFile marks replaced data (see Status.Held).
func (r *Root) heldFile() string { return r.stateFile() + ".held" }

func (r *Root) held() bool {
	_, err := os.Stat(r.heldFile())
	return err == nil
}

// Why RustFS is held (Status.HeldReason).
const (
	HeldReplaced      = "replaced"       // a rollback or restore replaced the data
	HeldRestoreUndone = "restore-undone" // a restore failed; the data before it was put back
	HeldRestoreFailed = "restore-failed" // a restore failed and the data couldn't be put back
)

func (r *Root) heldReason() string {
	b, err := os.ReadFile(r.heldFile())
	if err != nil {
		return ""
	}
	reason, _, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	switch reason {
	case HeldRestoreUndone, HeldRestoreFailed:
		return reason
	}
	return HeldReplaced
}

// hold keeps RustFS stopped after its data was replaced.
func (r *Root) hold(reason string) {
	if err := r.write(r.heldFile(), []byte(reason+" "+r.now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		r.log().Warn("s3: marking replaced data", "err", err)
	}
}

func (r *Root) unhold() {
	if err := os.Remove(r.heldFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.log().Warn("s3: clearing the replaced-data mark", "err", err)
	}
}

func (r *Root) runDir() string {
	if r.RunDir != "" {
		return r.RunDir
	}
	return RunDir
}

func (r *Root) write(p string, data []byte, mode os.FileMode) error {
	if r.Write != nil {
		return r.Write(p, data, mode)
	}
	if err := rootfile.EnsureRootDir(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return rootfile.WriteAtomic(p, data, mode)
}

func (r *Root) lookupUser(name string) (int, int, error) {
	if r.LookupUser != nil {
		return r.LookupUser(name)
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("the system account %s is missing (is RustFS installed?): %w", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

func (r *Root) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return sysexec.Output(ctx, r.Runner, name, args...)
}

// load reads the remembered setup (ErrNotSetUp when there is none).
func (r *Root) load() (*ApplyArgs, error) {
	b, err := rootfile.ReadFile(r.stateFile())
	if err != nil {
		if rootfile.IsNotExist(err) {
			return nil, ErrNotSetUp
		}
		return nil, err
	}
	var a ApplyArgs
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("the saved S3 setup is unreadable: %w", err)
	}
	return &a, nil
}

// Dataset is <pool>/s3.
func Dataset(pool string) string { return pool + "/s3" }

// dataset makes sure <pool>/s3 exists (HardlineOS's), is mounted and has
// the quota asked for; it returns its mountpoint.
func (r *Root) dataset(ctx context.Context, pool string, quota int64) (string, error) {
	ds := Dataset(pool)
	get := func() ([]byte, error) {
		return r.run(ctx, "zfs", "get", "-H", "-p", "-o", "value", "mountpoint,mounted,"+PropS3, ds)
	}
	out, err := get()
	if err != nil {
		var ce *sysexec.CommandError
		if !errors.As(err, &ce) || !strings.Contains(string(ce.Result.Stderr), "does not exist") {
			return "", err
		}
		if _, err := r.run(ctx, "zpool", "list", "-H", "-o", "name", pool); err != nil {
			return "", invalid("the pool %s isn't available", pool)
		}
		if _, err := r.run(ctx, "zfs", "create", "-o", PropS3+"=1", "-o", "devices=off", "-o", "setuid=off",
			"-o", "exec=off", "-o", "xattr=sa", "-o", "atime=off", ds); err != nil {
			return "", err
		}
		if out, err = get(); err != nil {
			return "", err
		}
	}
	f := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(f) != 3 {
		return "", fmt.Errorf("unexpected zfs output for %s", ds)
	}
	if strings.TrimSpace(f[2]) != "1" {
		return "", invalid("%s exists but wasn't made by HardlineOS's S3 storage; rename or remove it first", ds)
	}
	if strings.TrimSpace(f[1]) != "yes" {
		if _, err := r.run(ctx, "zfs", "mount", ds); err != nil {
			return "", fmt.Errorf("%s isn't mounted: %w", ds, err)
		}
	}
	mp := strings.TrimSpace(f[0])
	if !filepath.IsAbs(mp) || filepath.Clean(mp) != mp || mp == "/" {
		return "", fmt.Errorf("%s has no usable mountpoint (%q)", ds, mp)
	}
	q := "none"
	if quota > 0 {
		q = strconv.FormatInt(quota, 10)
	}
	if _, err := r.run(ctx, "zfs", "set", "refquota="+q, ds); err != nil {
		return "", fmt.Errorf("setting the storage limit: %w", err)
	}
	return mp, nil
}

// prepare makes <mp> (root, 0755), <mp>/data (RustFS's, 0700) and
// <mp>/hardyos (root, 0700), never following links.
func (r *Root) prepare(mp string, uid, gid int) error {
	if r.Prepare != nil {
		return r.Prepare(mp, uid, gid)
	}
	top, err := unix.Open(mp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", mp, err)
	}
	defer unix.Close(top)
	if err := unix.Fchown(top, 0, 0); err != nil {
		return err
	}
	if err := unix.Fchmod(top, 0o755); err != nil {
		return err
	}
	for _, d := range []struct {
		name     string
		uid, gid int
	}{{DataDir, uid, gid}, {MetaDir, 0, 0}} {
		if err := unix.Mkdirat(top, d.name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		fd, err := unix.Openat(top, d.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("opening %s/%s: %w", mp, d.name, err)
		}
		err = unix.Fchown(fd, d.uid, d.gid)
		if err == nil {
			err = unix.Fchmod(fd, 0o700)
		}
		unix.Close(fd)
		if err != nil {
			return err
		}
	}
	return nil
}

// mountpointRE: a mountpoint systemd's unit settings take as written.
var mountpointRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)

func (r *Root) dropInDir() string {
	if r.DropInDir != "" {
		return r.DropInDir
	}
	return "/run/systemd/system/" + Unit + ".d"
}

// DropIn is the unit's runtime drop-in: RustFS's /mnt is an empty
// read-only tmpfs (the unit's TemporaryFileSystem) with only its own
// volume bound in, writable (decision 580).
func DropIn(mp string) string {
	return "# Written by hardyd-priv (S3 storage); changes are replaced.\n[Service]\nBindPaths=" + filepath.Join(mp, DataDir) + "\n"
}

// Env renders rustfs.env: no secrets (they're systemd credentials).
func Env(mp string) string {
	var b strings.Builder
	b.WriteString("# Written by hardyd-priv (S3 storage); changes are replaced.\n")
	fmt.Fprintf(&b, "RUSTFS_VOLUMES=%s\n", filepath.Join(mp, DataDir))
	fmt.Fprintf(&b, "RUSTFS_ADDRESS=%s\n", InternalAddr)
	b.WriteString("RUSTFS_CONSOLE_ENABLE=false\n")
	b.WriteString("RUSTFS_REGION=" + Region + "\n")
	b.WriteString("RUSTFS_OBS_LOGGER_LEVEL=error\n")
	return b.String()
}

// Apply makes the dataset, writes RustFS's settings and credentials,
// (re)starts it when anything changed and remembers the setup.
func (r *Root) Apply(ctx context.Context, a ApplyArgs) (*Status, error) {
	if err := a.Check(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held() && r.heldReason() == HeldRestoreFailed {
		// Half-written data from a failed restore is never started: only
		// a rollback or another restore replaces it (third review of #63,
		// L-3).
		return nil, invalid("a restore of S3 storage stopped half way and its data couldn't be put back: roll back to the hardyos-before-restore snapshot, or restore again, first")
	}
	if err := r.apply(ctx, a); err != nil {
		return nil, err
	}
	r.unhold()
	b, _ := json.Marshal(a)
	if err := r.write(r.stateFile(), b, 0o600); err != nil {
		return nil, fmt.Errorf("remembering the setup: %w", err)
	}
	return r.status(ctx, &a)
}

func (r *Root) apply(ctx context.Context, a ApplyArgs) error {
	if prev, err := r.load(); err == nil && prev.Pool != a.Pool {
		return invalid("S3 storage is on the pool %s; turn it off before choosing another", prev.Pool)
	}
	uid, gid, err := r.lookupUser(SystemUser)
	if err != nil {
		return err
	}
	mp, err := r.dataset(ctx, a.Pool, a.QuotaBytes)
	if err != nil {
		return err
	}
	if err := r.prepare(mp, uid, gid); err != nil {
		return fmt.Errorf("preparing %s: %w", mp, err)
	}
	if !mountpointRE.MatchString(mp) {
		return fmt.Errorf("the dataset's mountpoint %q can't be given to RustFS's unit", mp)
	}
	dropIn := filepath.Join(r.dropInDir(), "hardyos-volume.conf")
	unitChanged := false
	if old, err := os.ReadFile(dropIn); err != nil || string(old) != DropIn(mp) {
		if err := r.write(dropIn, []byte(DropIn(mp)), 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", dropIn, err)
		}
		unitChanged = true
	}
	if unitChanged {
		if _, err := r.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	dir := r.runDir()
	files := map[string][]byte{
		filepath.Join(dir, "rustfs.env"):  []byte(Env(mp)),
		filepath.Join(dir, "root-access"): []byte(a.Root.AccessKey),
		filepath.Join(dir, "root-secret"): []byte(a.Root.SecretKey),
	}
	changed := unitChanged
	for p, data := range files {
		if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, data) {
			continue
		}
		if err := r.write(p, data, 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", p, err)
		}
		changed = true
	}
	verb := "start"
	if changed {
		verb = "restart"
	}
	if _, err := r.run(ctx, "systemctl", verb, Unit); err != nil {
		return fmt.Errorf("starting RustFS: %w", err)
	}
	return nil
}

// Stop turns RustFS off; the data stays. It isn't started again at boot.
func (r *Root) Stop(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.run(ctx, "systemctl", "stop", Unit)
	for _, f := range []string{"root-access", "root-secret", "rustfs.env"} {
		if err := os.Remove(filepath.Join(r.runDir(), f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.log().Warn("s3: removing", "file", f, "err", err)
		}
	}
	_ = os.Remove(filepath.Join(r.dropInDir(), "hardyos-volume.conf"))
	if r.held() && r.heldReason() == HeldRestoreFailed {
		// Half-written data from a failed restore: turning S3 storage off
		// and on again mustn't start RustFS on it. The hold and the setup
		// stay (rollbacks and restores need the pool), and only a rollback
		// or another restore ends it (final check of #63, Low-2).
		r.log().Warn("s3: stopped; the data a failed restore left stays held until it's rolled back or restored again")
		return nil
	}
	r.unhold()
	if err := os.Remove(r.stateFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// OnStart brings RustFS back after a restart or an update once its pool
// is mounted (the unit is never enabled at boot on its own: it would
// start on an empty folder where the pool belongs).
func (r *Root) OnStart(ctx context.Context) {
	a, err := r.load()
	if err != nil {
		if !errors.Is(err, ErrNotSetUp) {
			r.log().Warn("s3: saved setup unreadable", "err", err)
		}
		return
	}
	if r.held() {
		r.log().Info("s3: data was replaced; RustFS starts when hardyd has checked it")
		return
	}
	for i := 0; i < 60; i++ {
		r.mu.Lock()
		err := r.apply(ctx, *a)
		r.mu.Unlock()
		if err == nil {
			r.log().Info("S3 storage started")
			return
		}
		r.log().Warn("s3: not started yet", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// StatusArgs asks for the status.
type StatusArgs struct{}

// Status reports the unit and the dataset.
func (r *Root) Status(ctx context.Context) (*Status, error) {
	a, err := r.load()
	if errors.Is(err, ErrNotSetUp) {
		return &Status{Active: r.active(ctx)}, nil
	}
	if err != nil {
		return nil, err
	}
	return r.status(ctx, a)
}

func (r *Root) active(ctx context.Context) string {
	out, _ := r.run(ctx, "systemctl", "is-active", Unit)
	s := strings.TrimSpace(string(out))
	if s == "" {
		s = "unknown"
	}
	return s
}

func (r *Root) status(ctx context.Context, a *ApplyArgs) (*Status, error) {
	st := &Status{On: true, Pool: a.Pool, Dataset: Dataset(a.Pool), Active: r.active(ctx), Held: r.held(), HeldReason: r.heldReason()}
	out, err := r.run(ctx, "zfs", "get", "-H", "-p", "-o", "value", "mounted,used,refquota,available,usedbysnapshots", st.Dataset)
	if err != nil {
		return st, nil
	}
	f := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(f) == 5 {
		st.Mounted = strings.TrimSpace(f[0]) == "yes"
		st.Used, _ = strconv.ParseInt(strings.TrimSpace(f[1]), 10, 64)
		st.Quota, _ = strconv.ParseInt(strings.TrimSpace(f[2]), 10, 64)
		st.Available, _ = strconv.ParseInt(strings.TrimSpace(f[3]), 10, 64)
		st.SnapshotBytes, _ = strconv.ParseInt(strings.TrimSpace(f[4]), 10, 64)
	}
	return st, nil
}

// mountpoint is the dataset's mountpoint while S3 storage is on.
func (r *Root) mountpoint(ctx context.Context) (*ApplyArgs, string, error) {
	a, err := r.load()
	if err != nil {
		return nil, "", err
	}
	out, err := r.run(ctx, "zfs", "get", "-H", "-p", "-o", "value", "mountpoint,mounted,"+PropS3, Dataset(a.Pool))
	if err != nil {
		return nil, "", err
	}
	f := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(f) != 3 || strings.TrimSpace(f[1]) != "yes" || strings.TrimSpace(f[2]) != "1" {
		return nil, "", fmt.Errorf("%s isn't mounted", Dataset(a.Pool))
	}
	mp := strings.TrimSpace(f[0])
	if !filepath.IsAbs(mp) || filepath.Clean(mp) != mp || mp == "/" {
		return nil, "", fmt.Errorf("%s has no usable mountpoint", Dataset(a.Pool))
	}
	return a, mp, nil
}

// ---- the manifest ------------------------------------------------------

// MaxManifest bounds the manifest.
const MaxManifest = 8 << 20

// ManifestArgs carries hardyd's records (Manifest as JSON).
type ManifestArgs struct {
	Manifest json.RawMessage `json:"manifest"`
}

// WriteManifest writes HardlineOS's records of the buckets into the
// dataset (decision 587), so a snapshot, a cloud backup or a replica
// carries who owns and may use each bucket along with RustFS's own state.
func (r *Root) WriteManifest(ctx context.Context, a ManifestArgs) error {
	if len(a.Manifest) == 0 || len(a.Manifest) > MaxManifest {
		return invalid("the manifest is empty or too large")
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(a.Manifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return invalid("the manifest isn't readable: %v", err)
	}
	if err := m.Check(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, mp, err := r.mountpoint(ctx)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return rootfile.WriteInRootDir(filepath.Join(mp, MetaDir, ManifestName), b, 0o600, 0o700)
}

// Manifest reads the manifest in the dataset (hardyd adopts owners from
// it for buckets its records lost).
func (r *Root) Manifest(ctx context.Context) (*Manifest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, mp, err := r.mountpoint(ctx)
	if err != nil {
		return nil, err
	}
	return ReadManifest(mp)
}

// ReadManifest reads the manifest from a dataset's folder (restores).
func ReadManifest(mp string) (*Manifest, error) {
	b, err := rootfile.ReadFileInRootDir(filepath.Join(mp, MetaDir, ManifestName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, m.Check()
}

// ---- snapshots ---------------------------------------------------------

// Snapshot is one snapshot of the dataset.
type Snapshot struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Used    int64     `json:"used"`
}

var snapNameRE = regexp.MustCompile(`^hardyos-[a-z0-9][a-z0-9-]{0,62}$`)

// SnapshotArgs names a snapshot.
type SnapshotArgs struct {
	Name string `json:"name"`
	// Confirm repeats the snapshot's name (delete, rollback).
	Confirm string `json:"confirm,omitempty"`
}

// TakeSnapshot snapshots the dataset.
func (r *Root) TakeSnapshot(ctx context.Context, a SnapshotArgs) (*Snapshot, error) {
	if !snapNameRE.MatchString(a.Name) {
		return nil, invalid("a snapshot's name starts with hardyos- and is lower-case letters, digits and hyphens")
	}
	st, err := r.load()
	if err != nil {
		return nil, err
	}
	if _, err := r.run(ctx, "zfs", "snapshot", Dataset(st.Pool)+"@"+a.Name); err != nil {
		return nil, err
	}
	return &Snapshot{Name: a.Name, Created: r.now().UTC()}, nil
}

// Snapshots lists the dataset's snapshots, oldest first.
func (r *Root) Snapshots(ctx context.Context) ([]Snapshot, error) {
	st, err := r.load()
	if err != nil {
		return nil, err
	}
	out, err := r.run(ctx, "zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name,creation,used", "-s", "creation", "-d", "1", Dataset(st.Pool))
	if err != nil {
		return nil, err
	}
	return ParseSnapshots(out, Dataset(st.Pool)), nil
}

// ParseSnapshots reads `zfs list -t snapshot -o name,creation,used` output.
func ParseSnapshots(out []byte, ds string) []Snapshot {
	list := []Snapshot{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			continue
		}
		name, ok := strings.CutPrefix(f[0], ds+"@")
		if !ok {
			continue
		}
		c, _ := strconv.ParseInt(f[1], 10, 64)
		u, _ := strconv.ParseInt(f[2], 10, 64)
		list = append(list, Snapshot{Name: name, Created: time.Unix(c, 0).UTC(), Used: u})
	}
	return list
}

// DeleteSnapshot destroys one of the dataset's snapshots (its name typed
// again).
func (r *Root) DeleteSnapshot(ctx context.Context, a SnapshotArgs) error {
	if !snapNameRE.MatchString(a.Name) {
		return invalid("not a snapshot HardlineOS made")
	}
	if a.Confirm != a.Name {
		return invalid("type the snapshot's name to confirm")
	}
	st, err := r.load()
	if err != nil {
		return err
	}
	_, err = r.run(ctx, "zfs", "destroy", Dataset(st.Pool)+"@"+a.Name)
	return err
}

// Rollback puts the whole dataset back to a snapshot (its name typed
// again): RustFS is stopped, the current dataset is renamed aside as
// <pool>/s3-before-<time> (read only, not mounted, kept with every
// snapshot until an administrator removes it), <pool>/s3 is made again as
// a clone of the snapshot and promoted (so it owns the snapshots up to
// that one), and RustFS is started again. Returns the kept dataset.
func (r *Root) Rollback(ctx context.Context, a SnapshotArgs) (string, error) {
	if !snapNameRE.MatchString(a.Name) {
		return "", invalid("not a snapshot HardlineOS made")
	}
	if a.Confirm != a.Name {
		return "", invalid("type the snapshot's name to confirm")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return "", err
	}
	ds := Dataset(st.Pool)
	if _, err := r.run(ctx, "zfs", "list", "-H", "-o", "name", ds+"@"+a.Name); err != nil {
		return "", invalid("there's no snapshot %s", a.Name)
	}
	return r.replace(ctx, st, func(aside string) (string, error) { return aside + "@" + a.Name, nil })
}

// replace stops RustFS, renames <pool>/s3 aside and makes it again from
// the snapshot source() names (given the aside dataset's name). RustFS
// stays stopped (held) until hardyd applies the setup again. On a failure
// after the rename, the old dataset is put back.
func (r *Root) replace(ctx context.Context, st *ApplyArgs, source func(aside string) (string, error)) (string, error) {
	ds := Dataset(st.Pool)
	if _, err := r.run(ctx, "systemctl", "stop", Unit); err != nil {
		return "", fmt.Errorf("stopping RustFS: %w", err)
	}
	r.hold(HeldReplaced)
	aside := st.Pool + "/s3-before-" + r.now().UTC().Format("20060102-150405")
	if _, err := r.run(ctx, "zfs", "rename", ds, aside); err != nil {
		return "", fmt.Errorf("moving the current data aside: %w", err)
	}
	putBack := func(cause error) (string, error) {
		_, _ = r.run(context.WithoutCancel(ctx), "zfs", "destroy", ds)
		if _, err := r.run(context.WithoutCancel(ctx), "zfs", "rename", aside, ds); err != nil {
			return "", fmt.Errorf("%v; and putting the previous data back failed too (it's %s): %w", cause, aside, err)
		}
		return "", cause
	}
	snap, err := source(aside)
	if err != nil {
		return putBack(err)
	}
	if _, err := r.run(ctx, "zfs", "clone", "-o", PropS3+"=1", "-o", "devices=off", "-o", "setuid=off", "-o", "exec=off", snap, ds); err != nil {
		return putBack(fmt.Errorf("making the dataset from %s: %w", snap, err))
	}
	if _, err := r.run(ctx, "zfs", "promote", ds); err != nil {
		return putBack(fmt.Errorf("promoting %s: %w", ds, err))
	}
	// What was there stays, out of the way.
	for _, set := range [][]string{{"readonly=on"}, {"canmount=noauto"}} {
		if _, err := r.run(ctx, "zfs", append([]string{"set"}, append(set, aside)...)...); err != nil {
			r.log().Warn("s3: setting the kept dataset aside", "dataset", aside, "err", err)
		}
	}
	_, _ = r.run(ctx, "zfs", "unmount", aside)
	return aside, nil
}

// ReplaceFrom makes the dataset again from a snapshot of a restored copy
// (<pool>/s3-restores/<id>@<snapshot>, replication), keeping the current
// one aside. Returns the kept dataset.
func (r *Root) ReplaceFrom(ctx context.Context, snapshot string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return "", err
	}
	ds, snap, ok := strings.Cut(snapshot, "@")
	prefix := st.Pool + "/s3-restores/"
	if !ok || !strings.HasPrefix(ds, prefix) || zfs.ValidDatasetName(ds) != nil || !snapLabelRE.MatchString(snap) ||
		strings.Contains(strings.TrimPrefix(ds, prefix), "/") {
		return "", invalid("not a restored copy of S3 storage")
	}
	return r.replace(ctx, st, func(string) (string, error) { return snapshot, nil })
}

var snapLabelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,200}$`)

// ---- backups -----------------------------------------------------------

// HalfRestored reports whether the dataset holds what a failed restore
// left half written (held, restore-failed): it isn't a source for backups
// or replication until a rollback or another restore replaces it (review
// of #69, L3).
func (r *Root) HalfRestored() bool { return r.held() && r.heldReason() == HeldRestoreFailed }

// BackupSource is the dataset cloud backups snapshot (ErrNotSetUp when
// S3 storage isn't on). The manifest hardyd keeps in it is the
// snapshot's record of owners and shares.
func (r *Root) BackupSource(ctx context.Context) (dataset, pool string, err error) {
	a, err := r.load()
	if err != nil {
		return "", "", err
	}
	return Dataset(a.Pool), a.Pool, nil
}

// RestoreData replaces the whole dataset's contents from a version
// (cloud backups, decision 587): "s3" typed in confirm; RustFS stopped, a
// safety snapshot taken first, fill writes the version into the dataset's
// folder (and removes what the version doesn't have); RustFS stays
// stopped (held) until hardyd applies the setup again. Returns the safety
// snapshot's name.
func (r *Root) RestoreData(ctx context.Context, confirm string, fill func(ctx context.Context, dir, dataset string) error) (string, error) {
	if strings.TrimSpace(confirm) != "s3" {
		return "", invalid("type s3 to confirm replacing all of S3 storage")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, mp, err := r.mountpoint(ctx)
	if err != nil {
		return "", err
	}
	ds := Dataset(a.Pool)
	if _, err := r.run(ctx, "systemctl", "stop", Unit); err != nil {
		return "", fmt.Errorf("stopping RustFS: %w", err)
	}
	r.hold(HeldReplaced)
	safety := "hardyos-before-restore-" + r.now().UTC().Format("20060102-150405")
	if _, err := r.run(ctx, "zfs", "snapshot", ds+"@"+safety); err != nil {
		return "", fmt.Errorf("taking a safety snapshot: %w", err)
	}
	if err := fill(ctx, mp, ds); err != nil {
		// Half written: put the data from before the restore back (the
		// safety snapshot is the newest one) and keep RustFS held either
		// way (security re-review of #63, L-b).
		if _, rerr := r.run(context.WithoutCancel(ctx), "zfs", "rollback", ds+"@"+safety); rerr != nil {
			r.hold(HeldRestoreFailed)
			return safety, fmt.Errorf("%w; putting the data from before the restore back failed too (%v): S3 storage stays stopped, roll back to %s by hand", err, rerr, safety)
		}
		r.hold(HeldRestoreUndone)
		return safety, fmt.Errorf("%w; the data from before the restore was put back", err)
	}
	return safety, nil
}
