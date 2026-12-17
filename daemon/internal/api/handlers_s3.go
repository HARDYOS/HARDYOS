package api

// S3 storage (docs/s3.md, decisions 580-589): Control Panel › S3 Storage,
// the S3 Buckets app and File Manager's bucket locations. internal/s3 is
// root's side and the shared pieces; internal/s3/manage is hardyd's
// (records, RustFS's IAM, quotas). Every change runs as a job (s3.*,
// locked "s3") and is audited; the request waits for it, because some
// answers (an access key's secret) exist only once. Object uploads are
// streamed and audited like File Manager uploads.

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/cloudbackups"
	"github.com/hardyos/hardyos/daemon/internal/events"
	"github.com/hardyos/hardyos/daemon/internal/hostnames"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/ports"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/replication"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"github.com/hardyos/hardyos/daemon/internal/s3/manage"
)

// S3 job kinds.
const (
	JobKindS3Enable         = "s3.enable"
	JobKindS3Disable        = "s3.disable"
	JobKindS3Settings       = "s3.settings"
	JobKindS3BucketCreate   = "s3.bucket.create"
	JobKindS3BucketDelete   = "s3.bucket.delete"
	JobKindS3BucketShares   = "s3.bucket.shares"
	JobKindS3BucketOwner    = "s3.bucket.owner"
	JobKindS3Versioning     = "s3.bucket.versioning"
	JobKindS3KeyCreate      = "s3.key.create"
	JobKindS3KeyRevoke      = "s3.key.revoke"
	JobKindS3Limit          = "s3.limit"
	JobKindS3LinksRevoke    = "s3.links.revoke"
	JobKindS3ObjectsDelete  = "s3.objects.delete"
	JobKindS3Snapshot       = "s3.snapshot"
	JobKindS3SnapshotDelete = "s3.snapshot.delete"
	JobKindS3Rollback       = "s3.rollback"
	JobKindS3CleanUp        = "s3.accounts.cleanup"
	JobKindS3Restore        = "s3.accounts.restore"
	JobKindS3Dismiss        = "s3.attention.dismiss"
)

// s3Params is every S3 job's parameters (only what applies is set; never
// a secret: they're stored with the job).
type s3Params struct {
	Wait     string         `json:"wait"`
	UserID   int64          `json:"userId"`
	Admin    bool           `json:"admin,omitempty"`
	Bucket   string         `json:"bucket,omitempty"`
	Confirm  string         `json:"confirm,omitempty"`
	Force    bool           `json:"force,omitempty"`
	Shares   []manage.Share `json:"shares,omitempty"`
	Owner    int64          `json:"owner,omitempty"`
	On       bool           `json:"on,omitempty"`
	Name     string         `json:"name,omitempty"`
	Expires  *time.Time     `json:"expires,omitempty"`
	Key      string         `json:"key,omitempty"`
	Keys     []string       `json:"keys,omitempty"`
	Limit    int64          `json:"limit,omitempty"`
	Settings *S3Settings    `json:"settings,omitempty"`
	Pool     string         `json:"pool,omitempty"`
	// Digest is the restore plan the administrator was shown.
	Digest string `json:"digest,omitempty"`
}

// s3State is the API's S3 runtime: uploads in progress and the endpoint.
type s3State struct {
	mu      sync.Mutex
	uploads map[string]*s3Upload
	front   *s3Front
	// kick asks RunS3 for a pass now (a restore finished).
	kick chan struct{}
	// resumeFails and resumeNext back off s3AutoResume.
	resumeFails int
	resumeNext  time.Time
}

func (s *Server) newS3() {
	if s.cfg.DB == nil || s.cfg.Priv == nil || s.cfg.Installer != nil {
		return
	}
	s.s3 = &manage.Service{
		Store:    &manage.Store{DB: s.cfg.DB, Secrets: s.cfg.Secrets},
		Priv:     s.cfg.Priv,
		Accounts: s3Accounts{s},
		Log:      s.log,
	}
	if s.cfg.Alerts != nil {
		s.s3.Notify = s.cfg.Alerts
	}
	if s.cfg.S3Endpoint != "" {
		s.s3.Endpoint = s.cfg.S3Endpoint
	}
	s.s3run.uploads = map[string]*s3Upload{}
	s.s3run.kick = make(chan struct{}, 1)
	s.s3run.front = newS3Front(s)
	if s.cfg.Jobs != nil {
		s.registerS3Jobs(s.cfg.Jobs)
	}
}

// S3Service is S3 storage's hardyd side (tests, hardyd's wiring).
func (s *Server) S3Service() *manage.Service { return s.s3 }

// s3Accounts lists HardlineOS's accounts for S3 storage: turned-off ones
// and suspended domain accounts (found gone in the directory) are inactive
// (their IAM users are turned off and their keys stop working).
type s3Accounts struct{ s *Server }

func (a s3Accounts) List(ctx context.Context) ([]manage.Account, error) {
	list, err := a.s.users.List(ctx)
	if err != nil {
		return nil, err
	}
	gone, err := a.s.s3.Store.Suspended(ctx)
	if err != nil {
		return nil, err
	}
	anchors, err := a.anchors(ctx)
	if err != nil {
		return nil, err
	}
	purged, err := a.s.s3.Store.Purged(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]manage.Account, 0, len(list))
	for _, u := range list {
		// A row whose recorded anchor is still a predecessor's (replaced
		// non-interactively, the new owner hasn't signed in) has no S3
		// access (review of #69).
		pending := manage.PurgedPending(anchors[u.ID], purged[u.ID])
		out = append(out, manage.Account{ID: u.ID, Username: u.Username, Principal: u.Principal, Groups: u.Groups,
			Admin: u.IsAdmin(), Active: !u.Disabled && !gone[u.ID] && !pending, Domain: u.Source == auth.SourceDomain, Anchor: anchors[u.ID]})
	}
	return out, nil
}

// anchors are the directory objects domain account rows are recorded to
// (oidc_subjects; decision 541).
func (a s3Accounts) anchors(ctx context.Context) (map[int64]string, error) {
	rows, err := a.s.cfg.DB.QueryContext(ctx, `SELECT user_id, guid FROM oidc_subjects`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var g string
		if err := rows.Scan(&id, &g); err != nil {
			return nil, err
		}
		out[id] = g
	}
	return out, rows.Err()
}

// s3Purge removes the IAM user and keys of an account row that passed to
// another person, at once and whatever waits (final check of #63, M1).
func (s *Server) s3Purge(ctx context.Context, uid int64) {
	if s.s3 == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.s3.Purge(ctx, uid); err != nil {
		s.log.Warn("s3: removing a replaced account's IAM user", "user", uid, "err", err)
	}
}

// s3AccountGone: a domain account was found deleted, turned off or
// replaced in the directory; its S3 access ends now.
func (s *Server) s3AccountGone(ctx context.Context, uid int64) {
	if s.s3 == nil {
		return
	}
	s.s3MarkGone(ctx, uid)
	s.s3Sync(ctx, uid)
}

// s3MarkGone suspends a domain account found gone (endUserEverywhere then
// brings its S3 access in step). The suspension is in the database: it
// holds across restarts and while the directory can't be reached, and only
// the directory answering that the account is usable clears it
// (refreshS3Accounts).
func (s *Server) s3MarkGone(ctx context.Context, uid int64) {
	if s.s3 == nil {
		return
	}
	if err := s.s3.Store.Suspend(context.WithoutCancel(ctx), uid, "the directory said the account was deleted, turned off or replaced"); err != nil {
		s.log.Warn("s3: suspending an account", "user", uid, "err", err)
	}
}

// s3Sync brings one account's S3 access in step at once (turned off,
// deleted, signed out everywhere): keys stop working before the request
// that changed the account answers (decision 582).
func (s *Server) s3Sync(ctx context.Context, uid int64) {
	if s.s3 == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.s3.Sync(ctx, uid); err != nil {
		s.log.Warn("s3: bringing an account in step", "user", uid, "err", err)
	}
}

// refreshS3Accounts asks the directory about every domain account with
// S3 access, every 5 minutes and straight away (not through the 10-minute
// group cache): keys work without a desktop session, so nothing else would
// notice one deleted in the directory. A suspension is cleared only when
// the directory answers that the account is usable; while it can't be
// asked, a suspended account stays suspended.
func (s *Server) refreshS3Accounts(ctx context.Context) {
	if s.s3 == nil || s.signin == nil {
		return
	}
	rows, err := s.s3.Store.Users(ctx)
	if err != nil {
		return
	}
	for _, r := range rows {
		u, err := s.users.Get(ctx, r.UserID)
		if err != nil || u.Source != auth.SourceDomain || u.Disabled {
			continue
		}
		confirmed, err := s.signin.CheckNow(ctx, u)
		switch {
		case errors.Is(err, auth.ErrAccountGone):
			s.endUserEverywhere(ctx, u.ID)
			s.s3AccountGone(ctx, u.ID)
			s.recordSystem(ctx, "s3.account.gone", u.Username, "the domain account was deleted, turned off or replaced; its S3 access keys stopped working")
		case err == nil && confirmed:
			if cleared, err := s.s3.Store.Unsuspend(ctx, u.ID); err == nil && cleared {
				s.s3Sync(ctx, u.ID)
				s.recordSystem(ctx, "s3.account.back", u.Username, "the directory says the domain account is usable again; its S3 access keys work again")
			}
		}
	}
}

// RunS3 keeps S3 storage in step: the endpoint's listener, the
// reconcile every 30 seconds, health and alerts every minute, domain
// accounts every 5 minutes and the dataset's scheduled snapshots.
func (s *Server) RunS3(ctx context.Context, opts S3Options) {
	if s.s3 == nil {
		return
	}
	s.s3run.front.opts = opts
	rec := time.NewTicker(30 * time.Second)
	health := time.NewTicker(time.Minute)
	accts := time.NewTicker(5 * time.Minute)
	defer rec.Stop()
	defer health.Stop()
	defer accts.Stop()
	defer s.s3run.front.listen("")
	// Restores that replace S3 storage's dataset (cloud backups,
	// replication) leave RustFS held: a pass right after they end starts
	// it again and brings it in step.
	if s.cfg.Events != nil {
		sub := s.cfg.Events.Subscribe(0, true, 64)
		defer s.cfg.Events.Unsubscribe(sub)
		go func() {
			for e := range sub.C {
				if e.Type != events.TypeJobUpdated {
					continue
				}
				var j jobs.Job
				if json.Unmarshal(e.Data, &j) != nil || j.FinishedAt == nil {
					continue
				}
				if j.Kind == cloudbackups.JobRestore || j.Kind == replication.JobRestore {
					s.s3Kick()
				}
			}
		}()
	}
	tick := func() {
		on := s.s3.On(ctx)
		if on {
			s.s3run.front.listen(net.JoinHostPort(opts.ListenHost, strconv.Itoa(ports.S3)))
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			var res *manage.ReconcileResult
			var err error
			st, serr := s.s3.Status(cctx)
			switch {
			case serr == nil && st.Held && st.HeldReason == s3.HeldRestoreFailed:
				// Half-restored data: never started on its own.
				s.s3.NoteHeld(cctx, st.HeldReason)
			case serr == nil && st.Held:
				// The data was replaced (a restore or rollback): start RustFS
				// and bring it in step before the endpoint opens.
				s.s3.NoteHeld(cctx, st.HeldReason)
				res, err = s.s3AutoResume(cctx)
			default:
				res, err = s.s3.Reconcile(cctx)
				if errors.Is(err, manage.ErrRootRejected) {
					// The root account was made again: give RustFS the new one
					// (backing off while it keeps being refused).
					res, err = s.s3AutoResume(cctx)
				}
			}
			cancel()
			if err != nil {
				s.log.Warn("s3: reconcile", "err", err)
			}
			if res != nil && res.Changed() {
				s.recordSystem(ctx, "s3.reconcile", "s3", fmt.Sprintf("removed %d IAM users and %d stray access keys, turned off %d IAM users and %d access keys HardlineOS has no records of (an administrator decides), dropped %d access keys and %d buckets RustFS no longer has, recorded %d buckets without an owner",
					res.RemovedUsers, res.RemovedKeys, res.DisabledUsers, res.DisabledKeys, res.DroppedKeys, res.DroppedBuckets, res.AdoptedBuckets))
			}
			s.s3Uploads()
		} else {
			s.s3run.front.listen("")
		}
	}
	tick()
	for {
		select {
		case <-ctx.Done():
			return
		case <-rec.C:
			tick()
		case <-s.s3run.kick:
			tick()
		case <-health.C:
			s.s3.CheckHealth(ctx)
			if s.s3.Down() >= 2 {
				// Started again by root (a crash systemd gave up on, or a stop
				// by hand), as mail and Docker are, and brought in step.
				if _, err := s.s3AutoResume(ctx); err != nil {
					s.log.Warn("s3: starting RustFS again", "err", err)
				}
			}
			s.s3AutoSnapshots(ctx)
		case <-accts.C:
			s.refreshS3Accounts(ctx)
		}
	}
}

// s3Host is the name in the endpoint's address and share links: the
// desktop's configured name, never the request's Host header (security
// review of #63, L3).
func (s *Server) s3Host() string {
	if s.cfg.PublicHost != nil {
		if h := s.cfg.PublicHost(); h != "" {
			return h
		}
	}
	h, _ := os.Hostname()
	return strings.ToLower(h)
}

// s3NotHalfRestored refuses to start RustFS on data a failed restore
// left half written (third review of #63, L-3): only a rollback or
// another restore replaces it. Root refuses too.
func (s *Server) s3NotHalfRestored(ctx context.Context) error {
	st, err := s.s3.Status(ctx)
	if err == nil && st.Held && st.HeldReason == s3.HeldRestoreFailed {
		return s3.Invalid("a restore of S3 storage stopped half way and its data couldn't be put back: roll back to the hardyos-before-restore snapshot, or restore again, first")
	}
	return nil
}

// s3Kick asks RunS3 for a pass now.
func (s *Server) s3Kick() {
	select {
	case s.s3run.kick <- struct{}{}:
	default:
	}
}

// s3AutoResume is s3Resume when hardyd starts RustFS on its own (held
// data, a refused root account, RustFS down): after a failure it waits 1,
// 2, 4 ... up to 30 minutes before trying again (security re-review of
// #63, L-f).
func (s *Server) s3AutoResume(ctx context.Context) (*manage.ReconcileResult, error) {
	s.s3run.mu.Lock()
	wait, fails := time.Until(s.s3run.resumeNext), s.s3run.resumeFails
	s.s3run.mu.Unlock()
	if wait > 0 {
		return nil, fmt.Errorf("starting RustFS again in %s (it failed %d times)", wait.Round(time.Second), fails)
	}
	res, err := s.s3Resume(ctx)
	s.s3run.mu.Lock()
	defer s.s3run.mu.Unlock()
	if err != nil && !errors.Is(err, manage.ErrNeedsAdmin) && !errors.Is(err, manage.ErrUnsafe) {
		s.s3run.resumeFails++
		s.s3run.resumeNext = time.Now().Add(min(30*time.Minute, time.Minute<<min(s.s3run.resumeFails-1, 5)))
	} else {
		s.s3run.resumeFails, s.s3run.resumeNext = 0, time.Time{}
	}
	return res, err
}

// s3Resume starts RustFS with the saved setup and reconciles at once.
func (s *Server) s3Resume(ctx context.Context) (*manage.ReconcileResult, error) {
	return s.s3.Resume(ctx)
}

// S3Options are the endpoint's listener settings.
type S3Options struct {
	TLS        *tls.Config
	ListenHost string
}

func (s *Server) registerS3Jobs(m *jobs.Manager) {
	lock := func(json.RawMessage) string { return "s3" }
	kind := func(name string, admin bool, run func(ctx context.Context, p s3Params) (any, any, error)) {
		m.Register(jobs.Kind{Name: name, AdminOnly: admin, LockKey: lock, Run: func(jc *jobs.Context) (any, error) {
			var p s3Params
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			// full goes to the waiting request only; stored is what the
			// job keeps.
			full, stored, err := run(jc, p)
			s.waits.deliver(p.Wait, full, err)
			return stored, err
		}})
	}
	same := func(f func(ctx context.Context, p s3Params) (any, error)) func(ctx context.Context, p s3Params) (any, any, error) {
		return func(ctx context.Context, p s3Params) (any, any, error) {
			v, err := f(ctx, p)
			return v, v, err
		}
	}
	kind(JobKindS3Enable, true, same(func(ctx context.Context, p s3Params) (any, error) {
		st, err := s.s3.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		if p.Settings != nil {
			st.QuotaBytes, st.DefaultLimit = p.Settings.QuotaBytes, p.Settings.DefaultLimit
		}
		if st.Pool != "" && st.Pool != p.Pool {
			if st.Enabled {
				return nil, s3.Invalid("S3 storage is on the pool %s", st.Pool)
			}
			// Turning it on elsewhere would start an empty S3 storage and the
			// records of the buckets on the old pool would be dropped.
			if b, err := s.s3.Store.Buckets(ctx); err == nil && len(b) > 0 {
				return nil, s3.Invalid("S3 storage has buckets on the pool %s; turn it on there (moving it to another pool isn't possible yet)", st.Pool)
			}
		}
		st.Enabled, st.Pool = true, p.Pool
		if err := s.s3NotHalfRestored(ctx); err != nil {
			return nil, err
		}
		return s.s3.Apply(ctx, st)
	}))
	kind(JobKindS3Disable, true, same(func(ctx context.Context, p s3Params) (any, error) {
		if p.Confirm != "s3" {
			return nil, s3.Invalid("type s3 to confirm")
		}
		s.dropS3Uploads(0)
		return map[string]bool{"off": true}, s.s3.Disable(ctx)
	}))
	kind(JobKindS3Settings, true, same(func(ctx context.Context, p s3Params) (any, error) {
		st, err := s.s3.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		in := p.Settings
		st.QuotaBytes, st.DefaultLimit, st.Published, st.Snapshots = in.QuotaBytes, in.DefaultLimit, in.Published, in.Snapshots
		if in.MaxBuckets > 0 {
			st.MaxBuckets = in.MaxBuckets
		}
		if !st.Enabled {
			st, err = st.Normalize()
			if err != nil {
				return nil, err
			}
			return nil, s.s3.Store.SaveSettings(ctx, st)
		}
		if err := s.s3NotHalfRestored(ctx); err != nil {
			return nil, err
		}
		out, err := s.s3.Apply(ctx, st)
		if err == nil {
			s.remote.trigger()
		}
		return out, err
	}))
	kind(JobKindS3BucketCreate, false, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]string{"bucket": p.Bucket}, s.s3.CreateBucket(ctx, p.UserID, p.Bucket)
	}))
	kind(JobKindS3BucketDelete, false, same(func(ctx context.Context, p s3Params) (any, error) {
		s.dropS3UploadsFor(p.Bucket)
		return map[string]string{"bucket": p.Bucket}, s.s3.DeleteBucket(ctx, p.UserID, p.Bucket, p.Confirm, p.Force)
	}))
	kind(JobKindS3BucketShares, false, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]int{"shares": len(p.Shares)}, s.s3.SetShares(ctx, p.UserID, p.Bucket, p.Shares)
	}))
	kind(JobKindS3BucketOwner, true, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]int64{"owner": p.Owner}, s.s3.SetOwner(ctx, p.Bucket, p.Owner)
	}))
	kind(JobKindS3Versioning, false, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]bool{"versioning": p.On}, s.s3.SetVersioning(ctx, p.UserID, p.Bucket, p.On)
	}))
	kind(JobKindS3KeyCreate, false, func(ctx context.Context, p s3Params) (any, any, error) {
		k, c, err := s.s3.CreateKey(ctx, p.UserID, p.Name, p.Expires)
		if err != nil {
			return nil, nil, err
		}
		// The secret goes to the request only, never into the job record.
		return &S3NewKey{Key: *k, SecretKey: c.SecretKey}, k, nil
	})
	kind(JobKindS3KeyRevoke, false, same(func(ctx context.Context, p s3Params) (any, error) {
		uid := p.UserID
		if p.Admin {
			uid = 0
		}
		return s.s3.RevokeKey(ctx, uid, p.Key)
	}))
	kind(JobKindS3Limit, true, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]int64{"limit": p.Limit}, s.s3.SetLimit(ctx, p.Owner, p.Limit)
	}))
	kind(JobKindS3LinksRevoke, false, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]bool{"revoked": true}, s.s3.RotateSecret(ctx, p.UserID)
	}))
	kind(JobKindS3ObjectsDelete, false, same(func(ctx context.Context, p s3Params) (any, error) {
		c, _, err := s.s3.Resolve(ctx, p.UserID, p.Bucket, "write")
		if err != nil {
			return nil, err
		}
		n := 0
		for _, k := range p.Keys {
			if err := c.Delete(ctx, p.Bucket, k); err != nil {
				return map[string]int{"deleted": n}, err
			}
			n++
		}
		return map[string]int{"deleted": n}, nil
	}))
	kind(JobKindS3CleanUp, true, same(func(ctx context.Context, p s3Params) (any, error) {
		res, err := s.s3.CleanUp(ctx, p.Confirm)
		if res != nil && (res.RemovedUsers > 0 || res.RemovedKeys > 0) {
			s.recordSystem(ctx, "s3.accounts.cleaned", "s3", fmt.Sprintf("removed the IAM users %s and %d stray access keys HardlineOS had no records of",
				strings.Join(res.RemovedNames, ", "), res.RemovedKeys))
		}
		if err != nil {
			return nil, err
		}
		s.s3Kick()
		return res, nil
	}))
	kind(JobKindS3Dismiss, true, same(func(ctx context.Context, p s3Params) (any, error) {
		if err := s.s3.Dismiss(ctx, p.Confirm); err != nil {
			return nil, err
		}
		s.s3Kick()
		return map[string]bool{"dismissed": true}, nil
	}))
	kind(JobKindS3Restore, true, same(func(ctx context.Context, p s3Params) (any, error) {
		got, err := s.s3.RestoreAccounts(ctx, p.Confirm, p.Digest)
		if len(got) > 0 {
			names := make([]string, 0, len(got))
			for _, a := range got {
				keys := "no access keys"
				if len(a.Keys) > 0 {
					keys = "access keys " + strings.Join(a.Keys, ", ")
				}
				names = append(names, fmt.Sprintf("%s (%s)", a.Username, keys))
			}
			s.recordSystem(ctx, "s3.accounts.restored", "s3", "restored from the storage's record: "+strings.Join(names, ", "))
		}
		s.s3Kick()
		if err != nil {
			return nil, err
		}
		return map[string]any{"restored": got}, nil
	}))
	kind(JobKindS3Snapshot, true, same(func(ctx context.Context, p s3Params) (any, error) {
		var out s3.Snapshot
		err := s.cfg.Priv.Call(ctx, s3.OpSnapshot, s3.SnapshotArgs{Name: p.Name}, &out)
		return &out, err
	}))
	kind(JobKindS3SnapshotDelete, true, same(func(ctx context.Context, p s3Params) (any, error) {
		return map[string]string{"snapshot": p.Name}, s.cfg.Priv.Call(ctx, s3.OpSnapshotDelete, s3.SnapshotArgs{Name: p.Name, Confirm: p.Confirm}, nil)
	}))
	kind(JobKindS3Rollback, true, same(func(ctx context.Context, p s3Params) (any, error) {
		var out map[string]string
		// Closed before the data is replaced (third review of #63, L-6).
		s.s3.Close()
		s.dropS3Uploads(0)
		if err := s.cfg.Priv.Call(ctx, s3.OpRollback, s3.SnapshotArgs{Name: p.Name, Confirm: p.Confirm}, &out); err != nil {
			return nil, err
		}
		// RustFS's state is the snapshot's now (held, not started): start
		// it and bring hardyd's records and IAM in step before the endpoint
		// opens (keys made since are gone, revoked ones stay revoked,
		// decision 587).
		if _, err := s.s3Resume(ctx); err != nil {
			s.log.Warn("s3: starting S3 storage after a rollback", "err", err)
			s.s3Kick()
		}
		return out, nil
	}))
}

// S3NewKey is a new access key with its secret, shown once.
type S3NewKey struct {
	manage.Key
	SecretKey string `json:"secretKey"`
}

// s3JobWait is how long a request waits for its S3 job.
const s3JobWait = 2 * time.Minute

// runS3Job runs an S3 change as a job and waits for it; the audit entry
// says how it ended. ok is false when the answer was already written.
func (s *Server) runS3Job(w http.ResponseWriter, r *http.Request, u *auth.User, kind, title, target string, p s3Params) (any, bool) {
	if !s.jobsReady(w) {
		return nil, false
	}
	ref, ch := s.waits.add()
	p.Wait = ref
	p.UserID = u.ID
	id := u.ID
	j, err := s.cfg.Jobs.Submit(r.Context(), kind, title, p, &id)
	if err != nil {
		s.waits.drop(ref)
		internalError(s, w, err)
		return nil, false
	}
	select {
	case out := <-ch:
		if out.err != nil {
			s.record(r, u, kind, target, audit.Failure, out.err.Error()+" (job "+j.ID+")")
			s.writeS3Error(w, out.err)
			return nil, false
		}
		s.record(r, u, kind, target, audit.Success, "job "+j.ID)
		return out.val, true
	case <-time.After(s3JobWait):
		s.waits.drop(ref)
		s.record(r, u, kind, target, audit.Success, "job "+j.ID+" (still running)")
		writeJSON(w, http.StatusAccepted, JobAccepted{Job: j, Warnings: []string{"still running; see the job"}})
		return nil, false
	case <-r.Context().Done():
		s.waits.drop(ref)
		return nil, false
	}
}

func (s *Server) writeS3Error(w http.ResponseWriter, err error) {
	var pe *priv.Error
	switch {
	case s3.IsInvalid(err):
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, manage.ErrOff):
		writeError(w, http.StatusConflict, "off", err.Error())
	case errors.Is(err, manage.ErrUnsafe):
		writeError(w, http.StatusConflict, "unsafe", err.Error())
	case errors.Is(err, manage.ErrStillUnknown):
		writeError(w, http.StatusConflict, "still_unknown", err.Error())
	case errors.Is(err, manage.ErrWaitingForAdmin):
		writeError(w, http.StatusServiceUnavailable, "waiting_for_admin", err.Error())
	case errors.Is(err, manage.ErrNoBucket), errors.Is(err, manage.ErrNoKey), errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, manage.ErrNotAllowed):
		// Never says whether someone else's bucket exists (decision 583).
		writeError(w, http.StatusNotFound, "not_found", "there's no such bucket, or you can't use it")
	case errors.Is(err, manage.ErrNotOwner):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, manage.ErrExists):
		writeError(w, http.StatusConflict, "exists", err.Error())
	case s3.IsStatus(err, http.StatusForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "S3 storage refused that")
	case s3.IsCode(err, "NoSuchKey"):
		writeError(w, http.StatusNotFound, "not_found", "there's no such object")
	case s3.IsCode(err, "InvalidRequest") && strings.Contains(err.Error(), "quota"):
		writeError(w, http.StatusInsufficientStorage, "quota", "that's more than the storage limit leaves room for")
	case errors.As(err, &pe) && pe.Code == priv.CodeBadArgs:
		writeError(w, http.StatusBadRequest, "invalid", pe.Message)
	default:
		internalError(s, w, err)
	}
}

func (s *Server) s3Routes() {
	if s.s3 == nil {
		return
	}
	m := s.mux
	m.Handle("GET /api/v1/s3", s.authed(s.handleS3Info))
	m.Handle("GET /api/v1/s3/settings", s.admin(s.handleS3Settings))
	m.Handle("PUT /api/v1/s3/settings", s.admin(s.handleS3SaveSettings))
	m.Handle("POST /api/v1/s3/enable", s.admin(s.handleS3Enable))
	m.Handle("POST /api/v1/s3/disable", s.admin(s.handleS3Disable))
	m.Handle("GET /api/v1/s3/people", s.admin(s.handleS3People))
	m.Handle("PUT /api/v1/s3/people/{id}/limit", s.admin(s.handleS3Limit))
	m.Handle("GET /api/v1/s3/snapshots", s.admin(s.handleS3Snapshots))
	m.Handle("POST /api/v1/s3/snapshots", s.admin(s.handleS3Snapshot))
	m.Handle("POST /api/v1/s3/snapshots/{name}/delete", s.admin(s.handleS3SnapshotDelete))
	m.Handle("POST /api/v1/s3/snapshots/{name}/rollback", s.admin(s.handleS3Rollback))
	m.Handle("GET /api/v1/s3/attention", s.admin(s.handleS3Attention))
	m.Handle("POST /api/v1/s3/accounts/cleanup", s.admin(s.handleS3CleanUp))
	m.Handle("POST /api/v1/s3/attention/dismiss", s.admin(s.handleS3Dismiss))
	m.Handle("POST /api/v1/s3/accounts/restore", s.admin(s.handleS3RestoreAccounts))
	m.Handle("GET /api/v1/s3/buckets", s.authed(s.handleS3Buckets))
	m.Handle("POST /api/v1/s3/buckets", s.authed(s.handleS3CreateBucket))
	m.Handle("POST /api/v1/s3/buckets/{bucket}/delete", s.authed(s.handleS3DeleteBucket))
	m.Handle("PUT /api/v1/s3/buckets/{bucket}/shares", s.authed(s.handleS3Shares))
	m.Handle("PUT /api/v1/s3/buckets/{bucket}/owner", s.admin(s.handleS3Owner))
	m.Handle("GET /api/v1/s3/buckets/{bucket}/versioning", s.authed(s.handleS3GetVersioning))
	m.Handle("PUT /api/v1/s3/buckets/{bucket}/versioning", s.authed(s.handleS3SetVersioning))
	m.Handle("GET /api/v1/s3/buckets/{bucket}/objects", s.authed(s.handleS3Objects))
	m.Handle("GET /api/v1/s3/buckets/{bucket}/download", s.authed(s.handleS3Download))
	m.Handle("POST /api/v1/s3/buckets/{bucket}/objects/delete", s.authed(s.handleS3DeleteObjects))
	m.Handle("POST /api/v1/s3/buckets/{bucket}/folder", s.authed(s.handleS3Folder))
	m.Handle("POST /api/v1/s3/buckets/{bucket}/link", s.authed(s.handleS3Link))
	m.Handle("POST /api/v1/s3/buckets/{bucket}/uploads", s.authed(s.handleS3UploadStart))
	m.Handle("PUT /api/v1/s3/uploads/{id}/parts/{n}", s.authed(s.handleS3UploadPart))
	m.Handle("POST /api/v1/s3/uploads/{id}/complete", s.authed(s.handleS3UploadComplete))
	m.Handle("DELETE /api/v1/s3/uploads/{id}", s.authed(s.handleS3UploadCancel))
	m.Handle("POST /api/v1/s3/links/revoke", s.authed(s.handleS3RevokeLinks))
	m.Handle("GET /api/v1/s3/keys", s.authed(s.handleS3Keys))
	m.Handle("POST /api/v1/s3/keys", s.authed(s.handleS3CreateKey))
	m.Handle("DELETE /api/v1/s3/keys/{key}", s.authed(s.handleS3RevokeKey))
}

// ---- overview and settings ----------------------------------------------

// S3Info is what the desktop shows a person.
type S3Info struct {
	Enabled bool `json:"enabled"`
	// Endpoint is the address on the home network and NetBird;
	// PublicEndpoint the published one ("" when not published).
	Endpoint       string `json:"endpoint"`
	PublicEndpoint string `json:"publicEndpoint"`
	Region         string `json:"region"`
	// Used and Limit are this person's bytes (Limit 0: none).
	Used  int64 `json:"used"`
	Limit int64 `json:"limit"`
	// MaxBuckets is how many buckets one person may own.
	MaxBuckets int `json:"maxBuckets"`
}

func (s *Server) handleS3Info(w http.ResponseWriter, r *http.Request, u *auth.User) {
	st, err := s.s3.Store.Settings(r.Context())
	if err != nil {
		internalError(s, w, err)
		return
	}
	out := S3Info{Enabled: st.Enabled, Region: s3.Region, MaxBuckets: st.MaxBuckets}
	if st.Enabled {
		host := s.s3Host()
		out.Endpoint = "https://" + net.JoinHostPort(host, strconv.Itoa(ports.S3))
		if base := s.s3Base(r.Context()); st.Published && base != "" {
			out.PublicEndpoint = "https://" + hostnames.S3Label + "." + base
		}
		out.Used, out.Limit, _ = s.s3.Mine(r.Context(), u.ID)
	}
	writeJSON(w, http.StatusOK, out)
}

// s3Base is Remote Access's base domain ("" when none).
func (s *Server) s3Base(ctx context.Context) string {
	if s.cfg.Remote == nil {
		return ""
	}
	set, err := s.cfg.Remote.Store.Load(ctx)
	if err != nil {
		return ""
	}
	return set.BaseDomain
}

// S3Settings are the administrator's choices.
type S3Settings struct {
	QuotaBytes   int64 `json:"quotaBytes"`
	DefaultLimit int64 `json:"defaultLimit"`
	Published    bool  `json:"published"`
	Snapshots    bool  `json:"snapshots"`
	MaxBuckets   int   `json:"maxBuckets"`
}

// S3SettingsView is Control Panel › S3 Storage.
type S3SettingsView struct {
	S3Settings
	Enabled bool       `json:"enabled"`
	Pool    string     `json:"pool"`
	Status  *s3.Status `json:"status"`
	// Version is the pinned RustFS.
	Version string `json:"version"`
	// PublicName is s3.<base> ("" without Remote Access's base domain).
	PublicName string `json:"publicName"`
	Port       int    `json:"port"`
}

// RustFSVersion is the RustFS the image ships (the hook's pin).
const RustFSVersion = "1.0.7"

func (s *Server) handleS3Settings(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	st, err := s.s3.Store.Settings(r.Context())
	if err != nil {
		internalError(s, w, err)
		return
	}
	out := S3SettingsView{S3Settings: S3Settings{QuotaBytes: st.QuotaBytes, DefaultLimit: st.DefaultLimit, Published: st.Published, Snapshots: st.Snapshots, MaxBuckets: st.MaxBuckets},
		Enabled: st.Enabled, Pool: st.Pool, Version: RustFSVersion, Port: ports.S3}
	if base := s.s3Base(r.Context()); base != "" {
		out.PublicName = hostnames.S3Label + "." + base
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if stt, err := s.s3.Status(ctx); err == nil {
		out.Status = stt
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleS3SaveSettings(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req S3Settings
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, err := (manage.Settings{QuotaBytes: req.QuotaBytes, DefaultLimit: req.DefaultLimit, MaxBuckets: req.MaxBuckets}).Normalize(); err != nil {
		s.writeS3Error(w, err)
		return
	}
	if out, ok := s.runS3Job(w, r, u, JobKindS3Settings, "Change S3 storage settings", "s3", s3Params{Settings: &req}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// S3EnableRequest turns S3 storage on.
type S3EnableRequest struct {
	Pool         string `json:"pool"`
	QuotaBytes   int64  `json:"quotaBytes"`
	DefaultLimit int64  `json:"defaultLimit"`
}

func (s *Server) handleS3Enable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req S3EnableRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, err := (manage.Settings{QuotaBytes: req.QuotaBytes, DefaultLimit: req.DefaultLimit}).Normalize(); err != nil {
		s.writeS3Error(w, err)
		return
	}
	p := s3Params{Pool: req.Pool, Settings: &S3Settings{QuotaBytes: req.QuotaBytes, DefaultLimit: req.DefaultLimit}}
	if out, ok := s.runS3Job(w, r, u, JobKindS3Enable, "Turn on S3 storage", req.Pool, p); ok {
		s.remote.trigger()
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) handleS3Disable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req ConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3Disable, "Turn off S3 storage", "s3", s3Params{Confirm: req.Confirm}); ok {
		s.remote.trigger()
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleS3People(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	out, err := s.s3.People(r.Context())
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// S3LimitRequest sets a person's limit: -1 the default, 0 none, else bytes.
type S3LimitRequest struct {
	Limit int64 `json:"limit"`
}

func (s *Server) handleS3Limit(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req S3LimitRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3Limit, "Change an S3 storage limit", strconv.FormatInt(id, 10)+" limit="+strconv.FormatInt(req.Limit, 10),
		s3Params{Owner: id, Limit: req.Limit}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleS3Snapshots(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	out := []s3.Snapshot{}
	if err := s.cfg.Priv.Call(r.Context(), s3.OpSnapshots, nil, &out); err != nil {
		var pe *priv.Error
		if errors.As(err, &pe) && pe.Code == priv.CodeNotFound {
			writeJSON(w, http.StatusOK, []s3.Snapshot{})
			return
		}
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleS3Snapshot(w http.ResponseWriter, r *http.Request, u *auth.User) {
	name := "hardyos-manual-" + time.Now().UTC().Format("20060102-150405")
	if out, ok := s.runS3Job(w, r, u, JobKindS3Snapshot, "Snapshot S3 storage", name, s3Params{Name: name}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) handleS3SnapshotDelete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req ConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if _, ok := s.runS3Job(w, r, u, JobKindS3SnapshotDelete, "Delete an S3 storage snapshot", name, s3Params{Name: name, Confirm: req.Confirm}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleS3Rollback(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req ConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if out, ok := s.runS3Job(w, r, u, JobKindS3Rollback, "Put S3 storage back to a snapshot", name, s3Params{Name: name, Confirm: req.Confirm}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// handleS3Attention shows what S3 storage's reconcile left for an
// administrator: accounts and access keys RustFS has that HardlineOS has
// no records of (turned off), and what can be restored from the storage's
// own record.
func (s *Server) handleS3Attention(w http.ResponseWriter, r *http.Request, u *auth.User) {
	att, err := s.s3.Attention(r.Context())
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	writeJSON(w, http.StatusOK, att)
}

// handleS3Dismiss ends a wait with nothing unknown left ("dismiss the S3
// wait" typed; 409 while anything unknown is there; never removes
// anything).
func (s *Server) handleS3Dismiss(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req ConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if out, ok := s.runS3Job(w, r, u, JobKindS3Dismiss, "End S3 storage's wait for an administrator", "s3", s3Params{Confirm: req.Confirm}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// handleS3CleanUp deletes the accounts and keys RustFS has that
// HardlineOS has no records of ("clean up S3 accounts" typed).
func (s *Server) handleS3CleanUp(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req ConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if out, ok := s.runS3Job(w, r, u, JobKindS3CleanUp, "Remove S3 accounts HardlineOS has no records of", "s3", s3Params{Confirm: req.Confirm}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// S3RestoreAccountsRequest confirms restoring accounts: the typed phrase
// and the plan the administrator was shown (S3Attention.planDigest).
type S3RestoreAccountsRequest struct {
	Confirm    string `json:"confirm"`
	PlanDigest string `json:"planDigest"`
}

// handleS3RestoreAccounts restores S3 accounts and access keys from the
// storage's own record onto a server with no S3 records ("restore S3
// accounts and keys from this storage" typed, and the plan's digest).
func (s *Server) handleS3RestoreAccounts(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req S3RestoreAccountsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if out, ok := s.runS3Job(w, r, u, JobKindS3Restore, "Restore S3 accounts and access keys from the storage", "s3", s3Params{Confirm: req.Confirm, Digest: req.PlanDigest}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// s3AutoSnapshots takes the dataset's daily and weekly snapshots (keep 14
// and 8, like users and shared folders) and removes older ones.
func (s *Server) s3AutoSnapshots(ctx context.Context) {
	st, err := s.s3.Store.Settings(ctx)
	if err != nil || !st.Enabled || !st.Snapshots {
		return
	}
	var list []s3.Snapshot
	if err := s.cfg.Priv.Call(ctx, s3.OpSnapshots, nil, &list); err != nil {
		return
	}
	now := time.Now().UTC()
	plan := []struct {
		prefix string
		slot   string
		keep   int
	}{
		{"hardyos-auto-daily-", now.Format("20060102"), 14},
		{"hardyos-auto-weekly-", func() string { y, wk := now.ISOWeek(); return fmt.Sprintf("%04dw%02d", y, wk) }(), 8},
	}
	for _, p := range plan {
		var mine []string
		has := false
		for _, sn := range list {
			if strings.HasPrefix(sn.Name, p.prefix) {
				mine = append(mine, sn.Name)
				if sn.Name == p.prefix+p.slot {
					has = true
				}
			}
		}
		if !has {
			if err := s.cfg.Priv.Call(ctx, s3.OpSnapshot, s3.SnapshotArgs{Name: p.prefix + p.slot}, nil); err != nil {
				s.log.Warn("s3: scheduled snapshot", "err", err)
				continue
			}
			mine = append(mine, p.prefix+p.slot)
		}
		for len(mine) > p.keep {
			old := mine[0]
			mine = mine[1:]
			if err := s.cfg.Priv.Call(ctx, s3.OpSnapshotDelete, s3.SnapshotArgs{Name: old, Confirm: old}, nil); err != nil {
				s.log.Warn("s3: removing an old snapshot", "snapshot", old, "err", err)
			}
		}
	}
}

// ---- buckets ---------------------------------------------------------------

func (s *Server) handleS3Buckets(w http.ResponseWriter, r *http.Request, u *auth.User) {
	all := r.URL.Query().Get("all") == "1" && u.IsAdmin()
	out, err := s.s3.Visible(r.Context(), u.ID, all)
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// S3BucketRequest names a bucket.
type S3BucketRequest struct {
	Name string `json:"name"`
}

func (s *Server) handleS3CreateBucket(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req S3BucketRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s3.ValidBucket(req.Name); err != nil {
		s.writeS3Error(w, err)
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3BucketCreate, "Create the bucket "+req.Name, req.Name, s3Params{Bucket: req.Name}); ok {
		writeJSON(w, http.StatusCreated, map[string]string{"name": req.Name})
	}
}

// S3DeleteBucketRequest deletes a bucket: its name typed again, and force
// to delete what's in it too.
type S3DeleteBucketRequest struct {
	Confirm string `json:"confirm"`
	Force   bool   `json:"force"`
}

func (s *Server) handleS3DeleteBucket(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3DeleteBucketRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Confirm != b {
		writeError(w, http.StatusBadRequest, "invalid", "type the bucket's name to confirm")
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3BucketDelete, "Delete the bucket "+b, b+map[bool]string{true: " (with everything in it)", false: ""}[req.Force],
		s3Params{Bucket: b, Confirm: req.Confirm, Force: req.Force}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// S3SharesRequest replaces a bucket's shares.
type S3SharesRequest struct {
	Shares []manage.Share `json:"shares"`
}

func (s *Server) handleS3Shares(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3SharesRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var names []string
	for _, sh := range req.Shares {
		names = append(names, sh.Principal.Name+"="+string(sh.Access))
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3BucketShares, "Share the bucket "+b, b+" "+strings.Join(names, ","), s3Params{Bucket: b, Shares: req.Shares}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// S3OwnerRequest gives a bucket to another account.
type S3OwnerRequest struct {
	UserID int64 `json:"userId"`
}

func (s *Server) handleS3Owner(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3OwnerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3BucketOwner, "Give the bucket "+b+" to another account", b+" owner="+strconv.FormatInt(req.UserID, 10),
		s3Params{Bucket: b, Owner: req.UserID}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleS3GetVersioning(w http.ResponseWriter, r *http.Request, u *auth.User) {
	c, _, err := s.s3.Resolve(r.Context(), u.ID, r.PathValue("bucket"), "read")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	v, err := c.Versioning(r.Context(), r.PathValue("bucket"))
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": v == "Enabled", "status": v})
}

// S3VersioningRequest turns versioning on or suspends it.
type S3VersioningRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleS3SetVersioning(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3VersioningRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, ok := s.runS3Job(w, r, u, JobKindS3Versioning, "Change versioning of "+b, b+" versioning="+strconv.FormatBool(req.Enabled), s3Params{Bucket: b, On: req.Enabled}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- objects ------------------------------------------------------------

func (s *Server) handleS3Objects(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	q := r.URL.Query()
	prefix := q.Get("prefix")
	if err := s3.ValidPrefix(prefix); err != nil {
		s.writeS3Error(w, err)
		return
	}
	token := q.Get("token")
	if len(token) > 1024 {
		writeError(w, http.StatusBadRequest, "invalid", "bad page token")
		return
	}
	c, _, err := s.s3.Resolve(r.Context(), u.ID, b, "read")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	l, err := c.List(r.Context(), b, prefix, "/", token, 500)
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	// Keys the desktop can't show as a path are left out of the listing
	// (decision 586): they're still reachable with an S3 client.
	keep := l.Objects[:0]
	hidden := 0
	for _, o := range l.Objects {
		if o.Key == prefix {
			continue // the folder's own marker
		}
		if s3.ValidKey(o.Key) != nil {
			hidden++
			continue
		}
		keep = append(keep, o)
	}
	l.Objects = keep
	pre := l.Prefixes[:0]
	for _, p := range l.Prefixes {
		if s3.ValidPrefix(p) == nil {
			pre = append(pre, p)
		} else {
			hidden++
		}
	}
	l.Prefixes = pre
	writeJSON(w, http.StatusOK, S3Listing{Listing: *l, Hidden: hidden})
}

// S3Listing is one page of a bucket's folder.
type S3Listing struct {
	s3.Listing
	// Hidden counts names the desktop doesn't show (not plain paths).
	Hidden int `json:"hidden"`
}

func (s *Server) handleS3Download(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	key := r.URL.Query().Get("key")
	if err := s3.ValidKey(key); err != nil || strings.HasSuffix(key, "/") {
		writeError(w, http.StatusBadRequest, "invalid", "choose a file")
		return
	}
	c, _, err := s.s3.Resolve(r.Context(), u.ID, b, "read")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	res, err := c.Get(r.Context(), b, key, r.Header.Get("Range"))
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	defer res.Body.Close()
	h := w.Header()
	for _, k := range []string{"Content-Length", "Content-Range", "Last-Modified", "ETag", "Accept-Ranges"} {
		if v := res.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	// Always a download, never rendered on the desktop's origin.
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", disposition("attachment", path.Base(key)))
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "private, no-store")
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

// S3KeysRequest names objects.
type S3KeysRequest struct {
	Keys []string `json:"keys"`
}

func (s *Server) handleS3DeleteObjects(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3KeysRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Keys) == 0 || len(req.Keys) > 1000 {
		writeError(w, http.StatusBadRequest, "invalid", "choose 1-1000 objects")
		return
	}
	for _, k := range req.Keys {
		if err := s3.ValidKey(k); err != nil {
			s.writeS3Error(w, err)
			return
		}
	}
	if _, _, err := s.s3.Resolve(r.Context(), u.ID, b, "write"); err != nil {
		s.writeS3Error(w, err)
		return
	}
	target := b + ": " + strings.Join(req.Keys[:min(len(req.Keys), 5)], ", ")
	if len(req.Keys) > 5 {
		target += fmt.Sprintf(" and %d more", len(req.Keys)-5)
	}
	if out, ok := s.runS3Job(w, r, u, JobKindS3ObjectsDelete, "Delete objects in "+b, target, s3Params{Bucket: b, Keys: req.Keys}); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

// S3KeyRequest names one object or folder.
type S3KeyRequest struct {
	Key string `json:"key"`
}

func (s *Server) handleS3Folder(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3KeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !strings.HasSuffix(req.Key, "/") {
		req.Key += "/"
	}
	if err := s3.ValidKey(req.Key); err != nil {
		s.writeS3Error(w, err)
		return
	}
	c, _, err := s.s3.Resolve(r.Context(), u.ID, b, "write")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	if err := c.Put(r.Context(), b, req.Key, nil, 0, ""); err != nil {
		s.record(r, u, "s3.object.folder", b+"/"+req.Key, audit.Failure, err.Error())
		s.writeS3Error(w, err)
		return
	}
	s.record(r, u, "s3.object.folder", b+"/"+req.Key, audit.Success, "")
	w.WriteHeader(http.StatusNoContent)
}

// S3LinkRequest asks for a share link to one object.
type S3LinkRequest struct {
	Key string `json:"key"`
	// ExpiresIn is seconds (at most 7 days).
	ExpiresIn int64 `json:"expiresIn"`
	// Public: the published address (else the home network's).
	Public bool `json:"public"`
}

// S3Link is a presigned download link.
type S3Link struct {
	URL     string    `json:"url"`
	Expires time.Time `json:"expires"`
}

func (s *Server) handleS3Link(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3LinkRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s3.ValidKey(req.Key); err != nil || strings.HasSuffix(req.Key, "/") {
		writeError(w, http.StatusBadRequest, "invalid", "choose a file")
		return
	}
	exp := time.Duration(req.ExpiresIn) * time.Second
	if exp < time.Minute || exp > s3.MaxPresign {
		writeError(w, http.StatusBadRequest, "invalid", "a link lasts between a minute and 7 days")
		return
	}
	c, _, err := s.s3.Resolve(r.Context(), u.ID, b, "read")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	if c.Creds.AccessKey != s3.IAMUser(u.ID) {
		// An administrator browsing someone else's bucket: links are only
		// ever signed by a person for buckets they may use themselves, so
		// the root account never signs one (decision 586).
		writeError(w, http.StatusForbidden, "forbidden", "share links are made by people who use the bucket themselves")
		return
	}
	if _, _, _, err := c.Head(r.Context(), b, req.Key); err != nil {
		s.writeS3Error(w, err)
		return
	}
	host := s.s3Host()
	base := &url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.Itoa(ports.S3))}
	if req.Public {
		st, _ := s.s3.Store.Settings(r.Context())
		pb := s.s3Base(r.Context())
		if !st.Published || pb == "" {
			writeError(w, http.StatusConflict, "not_published", "S3 storage isn't published; an administrator can publish it in Control Panel › S3 Storage")
			return
		}
		base = &url.URL{Scheme: "https", Host: hostnames.S3Label + "." + pb}
	}
	obj := *base
	obj.Path = "/" + b + "/" + req.Key
	now := time.Now()
	link, err := s3.Presign(http.MethodGet, &obj, c.Creds, now, exp)
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	s.record(r, u, "s3.link.create", b+"/"+req.Key, audit.Success, fmt.Sprintf("expires in %s, %s", exp, map[bool]string{true: "published address", false: "home network"}[req.Public]))
	writeJSON(w, http.StatusOK, S3Link{URL: link, Expires: now.Add(exp).UTC()})
}

func (s *Server) handleS3RevokeLinks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := s.runS3Job(w, r, u, JobKindS3LinksRevoke, "Revoke S3 share links", u.Username, s3Params{}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- access keys --------------------------------------------------------

func (s *Server) handleS3Keys(w http.ResponseWriter, r *http.Request, u *auth.User) {
	uid := u.ID
	if r.URL.Query().Get("all") == "1" && u.IsAdmin() {
		uid = 0
	}
	keys, err := s.s3.Store.Keys(r.Context(), uid)
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// S3CreateKeyRequest makes an access key.
type S3CreateKeyRequest struct {
	Name    string     `json:"name"`
	Expires *time.Time `json:"expires,omitempty"`
}

func (s *Server) handleS3CreateKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req S3CreateKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s3.ValidKeyName(req.Name); err != nil {
		s.writeS3Error(w, err)
		return
	}
	out, ok := s.runS3Job(w, r, u, JobKindS3KeyCreate, "Create an S3 access key", req.Name, s3Params{Name: req.Name, Expires: req.Expires})
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleS3RevokeKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	k := r.PathValue("key")
	if err := s3.ValidAccessKey(k); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "there's no such access key")
		return
	}
	// Administrators may revoke anyone's key.
	if _, ok := s.runS3Job(w, r, u, JobKindS3KeyRevoke, "Revoke an S3 access key", k, s3Params{Key: k, Admin: u.IsAdmin()}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- uploads (multipart through hardyd) -----------------------------------

// S3PartSize is the size of every part but the last (RustFS needs at
// least 5 MiB; at most 10000 parts: 160 GiB per object through the
// desktop, larger with an S3 client).
const S3PartSize = 16 << 20

// s3UploadIdle ends an upload nothing was sent to for this long.
const s3UploadIdle = 6 * time.Hour

type s3Upload struct {
	mu       sync.Mutex
	id       string
	user     int64
	bucket   string
	key      string
	size     int64
	uploadID string
	parts    map[int]string
	last     time.Time
}

// S3UploadStart begins an upload.
type S3UploadStart struct {
	Key  string `json:"key"`
	Size int64  `json:"size"`
}

// S3UploadStarted says how to send it.
type S3UploadStarted struct {
	ID       string `json:"id"`
	PartSize int64  `json:"partSize"`
	Parts    int    `json:"parts"`
}

func (s *Server) handleS3UploadStart(w http.ResponseWriter, r *http.Request, u *auth.User) {
	b := r.PathValue("bucket")
	var req S3UploadStart
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s3.ValidKey(req.Key); err != nil || strings.HasSuffix(req.Key, "/") {
		writeError(w, http.StatusBadRequest, "invalid", "choose a file name")
		return
	}
	if req.Size < 0 || req.Size > S3PartSize*10000 {
		writeError(w, http.StatusBadRequest, "invalid", "files up to 160 GiB upload from the desktop; use an S3 client for larger ones")
		return
	}
	c, _, err := s.s3.Resolve(r.Context(), u.ID, b, "write")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	s.s3run.mu.Lock()
	n := 0
	for _, up := range s.s3run.uploads {
		if up.user == u.ID {
			n++
		}
	}
	s.s3run.mu.Unlock()
	if n >= 20 {
		writeError(w, http.StatusTooManyRequests, "busy", "finish some uploads first")
		return
	}
	ctype := mime.TypeByExtension(path.Ext(req.Key))
	uploadID, err := c.CreateMultipart(r.Context(), b, req.Key, ctype)
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	up := &s3Upload{id: randomToken(), user: u.ID, bucket: b, key: req.Key, size: req.Size, uploadID: uploadID, parts: map[int]string{}, last: time.Now()}
	s.s3run.mu.Lock()
	s.s3run.uploads[up.id] = up
	s.s3run.mu.Unlock()
	parts := int((req.Size + S3PartSize - 1) / S3PartSize)
	writeJSON(w, http.StatusCreated, S3UploadStarted{ID: up.id, PartSize: S3PartSize, Parts: max(parts, 1)})
}

// upload finds one of u's uploads.
func (s *Server) s3UploadOf(w http.ResponseWriter, r *http.Request, u *auth.User) *s3Upload {
	s.s3run.mu.Lock()
	up := s.s3run.uploads[r.PathValue("id")]
	s.s3run.mu.Unlock()
	if up == nil || up.user != u.ID {
		writeError(w, http.StatusNotFound, "not_found", "no such upload (it may have expired)")
		return nil
	}
	return up
}

func (s *Server) handleS3UploadPart(w http.ResponseWriter, r *http.Request, u *auth.User) {
	up := s.s3UploadOf(w, r, u)
	if up == nil {
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	parts := int((up.size + S3PartSize - 1) / S3PartSize)
	if err != nil || n < 1 || n > max(parts, 1) {
		writeError(w, http.StatusBadRequest, "invalid", "bad part number")
		return
	}
	want := int64(S3PartSize)
	if n == max(parts, 1) {
		want = up.size - int64(n-1)*S3PartSize
	}
	if r.ContentLength != want {
		writeError(w, http.StatusBadRequest, "invalid", fmt.Sprintf("part %d is %d bytes", n, want))
		return
	}
	// Access is checked again for every part (a share taken away stops an
	// upload in progress).
	c, _, err := s.s3.Resolve(r.Context(), u.ID, up.bucket, "write")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	etag, err := c.UploadPart(r.Context(), up.bucket, up.key, up.uploadID, n, io.LimitReader(r.Body, want), want)
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	up.mu.Lock()
	up.parts[n] = etag
	up.last = time.Now()
	up.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleS3UploadComplete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	up := s.s3UploadOf(w, r, u)
	if up == nil {
		return
	}
	parts := max(int((up.size+S3PartSize-1)/S3PartSize), 1)
	up.mu.Lock()
	var list []s3.Part
	for i := 1; i <= parts; i++ {
		e, ok := up.parts[i]
		if !ok {
			up.mu.Unlock()
			writeError(w, http.StatusConflict, "incomplete", fmt.Sprintf("part %d hasn't been sent", i))
			return
		}
		list = append(list, s3.Part{Number: i, ETag: e})
	}
	up.mu.Unlock()
	c, _, err := s.s3.Resolve(r.Context(), u.ID, up.bucket, "write")
	if err != nil {
		s.writeS3Error(w, err)
		return
	}
	if err := c.CompleteMultipart(r.Context(), up.bucket, up.key, up.uploadID, list); err != nil {
		s.record(r, u, "s3.object.upload", up.bucket+"/"+up.key, audit.Failure, err.Error())
		s.writeS3Error(w, err)
		return
	}
	s.s3run.mu.Lock()
	delete(s.s3run.uploads, up.id)
	s.s3run.mu.Unlock()
	s.record(r, u, "s3.object.upload", up.bucket+"/"+up.key, audit.Success, strconv.FormatInt(up.size, 10)+" bytes")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleS3UploadCancel(w http.ResponseWriter, r *http.Request, u *auth.User) {
	up := s.s3UploadOf(w, r, u)
	if up == nil {
		return
	}
	s.abortS3Upload(r.Context(), up)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) abortS3Upload(ctx context.Context, up *s3Upload) {
	s.s3run.mu.Lock()
	delete(s.s3run.uploads, up.id)
	s.s3run.mu.Unlock()
	if root, err := s.s3RootClient(ctx); err == nil {
		_ = root.AbortMultipart(context.WithoutCancel(ctx), up.bucket, up.key, up.uploadID)
	}
}

// s3RootClient is the root account's client (aborting uploads of people
// who may no longer write).
func (s *Server) s3RootClient(ctx context.Context) (*s3.Client, error) {
	c, err := s.s3.Store.RootCreds(ctx)
	if err != nil {
		return nil, err
	}
	ep := s.cfg.S3Endpoint
	if ep == "" {
		ep = "http://" + s3.InternalAddr
	}
	return &s3.Client{Endpoint: ep, Creds: c}, nil
}

// s3Uploads ends idle uploads.
func (s *Server) s3Uploads() {
	s.s3run.mu.Lock()
	var idle []*s3Upload
	for _, up := range s.s3run.uploads {
		up.mu.Lock()
		if time.Since(up.last) > s3UploadIdle {
			idle = append(idle, up)
		}
		up.mu.Unlock()
	}
	s.s3run.mu.Unlock()
	for _, up := range idle {
		s.abortS3Upload(context.Background(), up)
	}
}

func (s *Server) dropS3Uploads(uid int64) {
	s.s3run.mu.Lock()
	var drop []*s3Upload
	for _, up := range s.s3run.uploads {
		if uid == 0 || up.user == uid {
			drop = append(drop, up)
		}
	}
	s.s3run.mu.Unlock()
	for _, up := range drop {
		s.abortS3Upload(context.Background(), up)
	}
}

func (s *Server) dropS3UploadsFor(bucket string) {
	s.s3run.mu.Lock()
	var drop []*s3Upload
	for _, up := range s.s3run.uploads {
		if up.bucket == bucket {
			drop = append(drop, up)
		}
	}
	s.s3run.mu.Unlock()
	for _, up := range drop {
		s.abortS3Upload(context.Background(), up)
	}
}
