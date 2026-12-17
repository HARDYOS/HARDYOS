package manage

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/secretbox"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Store is hardyd's records (migration 0210_s3.sql) and settings.
type Store struct {
	DB *store.DB
	// Secrets gives the sealing key (purpose "s3"); nil: a key that lasts
	// as long as the process (tests).
	Secrets secretbox.Source

	once     sync.Once
	fallback secretbox.Source
}

// Setting names.
const (
	SettingSettings = "s3.settings"
	SettingRoot     = "s3.root"
	sealPurpose     = "s3"
)

// Settings are the administrator's choices.
type Settings struct {
	Enabled bool   `json:"enabled"`
	Pool    string `json:"pool"`
	// QuotaBytes caps the whole dataset (refquota; 0: none).
	QuotaBytes int64 `json:"quotaBytes"`
	// DefaultLimit is each person's storage limit unless set for them
	// (bytes; 0: none).
	DefaultLimit int64 `json:"defaultLimit"`
	// Published: s3.<base> through Remote s3.Access (public, signed requests
	// only).
	Published bool `json:"published"`
	// s3.MaxBuckets is how many buckets one person may own.
	MaxBuckets int `json:"maxBuckets"`
	// Snapshots: daily (keep 14) and weekly (keep 8) snapshots of the
	// dataset, like users and shared folders.
	Snapshots bool `json:"snapshots"`
}

// DefaultMaxBuckets is the default bucket count per person.
const DefaultMaxBuckets = 100

// Normalize checks settings and fills in defaults.
func (s Settings) Normalize() (Settings, error) {
	if s.QuotaBytes < 0 || s.DefaultLimit < 0 {
		return s, s3.Invalid("limits can't be negative")
	}
	if s.QuotaBytes > 0 && s.QuotaBytes < 1<<30 {
		return s, s3.Invalid("the storage limit is at least 1 GiB")
	}
	if s.MaxBuckets == 0 {
		s.MaxBuckets = DefaultMaxBuckets
	}
	if s.MaxBuckets < 1 || s.MaxBuckets > 1000 {
		return s, s3.Invalid("a person may own 1-1000 buckets")
	}
	return s, nil
}

func (s *Store) key(ctx context.Context) ([]byte, error) {
	src := s.Secrets
	if src == nil {
		s.once.Do(func() { s.fallback = secretbox.NewStaticSource() })
		src = s.fallback
	}
	return src.Key(ctx, sealPurpose)
}

func (s *Store) seal(ctx context.Context, aad string, plain []byte) (string, error) {
	k, err := s.key(ctx)
	if err != nil {
		return "", err
	}
	b, err := secretbox.Seal(k, plain, []byte(aad))
	if err != nil {
		return "", err
	}
	return "v1:" + base64.RawStdEncoding.EncodeToString(b), nil
}

// ErrSealed: a sealed value can't be opened (another server's key).
var ErrSealed = errors.New("a sealed S3 secret can't be opened")

func (s *Store) open(ctx context.Context, aad, raw string) ([]byte, error) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(raw, "v1:"))
	if err != nil || !strings.HasPrefix(raw, "v1:") {
		return nil, ErrSealed
	}
	k, err := s.key(ctx)
	if err != nil {
		return nil, err
	}
	p, err := secretbox.Open(k, b, []byte(aad))
	if err != nil {
		return nil, ErrSealed
	}
	return p, nil
}

// Settings loads the settings (defaults when none are saved).
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	raw, err := s.DB.GetSetting(ctx, SettingSettings)
	if errors.Is(err, store.ErrNotFound) || raw == "" {
		return Settings{MaxBuckets: DefaultMaxBuckets, Snapshots: true}, nil
	}
	if err != nil {
		return Settings{}, err
	}
	var st Settings
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return Settings{}, err
	}
	if st.MaxBuckets == 0 {
		st.MaxBuckets = DefaultMaxBuckets
	}
	return st, nil
}

// SaveSettings stores the settings.
func (s *Store) SaveSettings(ctx context.Context, st Settings) error {
	b, _ := json.Marshal(st)
	return s.DB.SetSetting(ctx, SettingSettings, string(b))
}

// RootCreds returns RustFS's root account, making it the first time (or
// again when the sealed copy can't be opened: RustFS's IAM data isn't
// encrypted with it, so a new one works with the same data; decision 581).
func (s *Store) RootCreds(ctx context.Context) (s3.Creds, error) {
	raw, err := s.DB.GetSetting(ctx, SettingRoot)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return s3.Creds{}, err
	}
	if raw != "" {
		p, err := s.open(ctx, "settings:"+SettingRoot, raw)
		switch {
		case err == nil:
			var c s3.Creds
			if json.Unmarshal(p, &c) == nil && c.Valid() {
				return c, nil
			}
		case !errors.Is(err, ErrSealed):
			// The key couldn't be had (a transient failure): never a new
			// root account for that (security review of #63, L1).
			return s3.Creds{}, err
		}
	}
	c := s3.Creds{AccessKey: "hardyosroot" + s3.RandomAlnum(16, false), SecretKey: s3.RandomAlnum(48, true)}
	b, _ := json.Marshal(c)
	sealed, err := s.seal(ctx, "settings:"+SettingRoot, b)
	if err != nil {
		return s3.Creds{}, err
	}
	if err := s.DB.SetSetting(ctx, SettingRoot, sealed); err != nil {
		return s3.Creds{}, err
	}
	return c, nil
}

// ---- people ------------------------------------------------------------

// UserRow is one account's S3 record.
type UserRow struct {
	UserID int64
	Secret string // the IAM user's secret (opened)
	// Limit: -1 the default, 0 none, else bytes.
	Limit int64
}

// s3.Creds is the person's own IAM credentials.
func (u UserRow) Creds() s3.Creds {
	return s3.Creds{AccessKey: s3.IAMUser(u.UserID), SecretKey: u.Secret}
}

func userAAD(id int64) string { return fmt.Sprintf("s3_users:%d", id) }

// User reads an account's record (sql.ErrNoRows when none).
func (s *Store) User(ctx context.Context, id int64) (*UserRow, error) {
	var raw string
	u := &UserRow{UserID: id}
	if err := s.DB.QueryRowContext(ctx, `SELECT secret, limit_bytes FROM s3_users WHERE user_id = ?`, id).Scan(&raw, &u.Limit); err != nil {
		return nil, err
	}
	p, err := s.open(ctx, userAAD(id), raw)
	if err != nil {
		return nil, err
	}
	u.Secret = string(p)
	return u, nil
}

// Users lists every account's record.
func (s *Store) Users(ctx context.Context) ([]UserRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_id, secret, limit_bytes FROM s3_users ORDER BY user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserRow
	for rows.Next() {
		var u UserRow
		var raw string
		if err := rows.Scan(&u.UserID, &raw, &u.Limit); err != nil {
			return nil, err
		}
		if p, err := s.open(ctx, userAAD(u.UserID), raw); err == nil {
			u.Secret = string(p)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// PutUser stores an account's record with a new secret.
func (s *Store) PutUser(ctx context.Context, id int64, secret string) error {
	sealed, err := s.seal(ctx, userAAD(id), []byte(secret))
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO s3_users (user_id, secret, created_at) VALUES (?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret`, id, sealed, store.Now())
	return err
}

// SetLimit sets an account's limit (-1 default, 0 none).
func (s *Store) SetLimit(ctx context.Context, id, limit int64) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE s3_users SET limit_bytes = ? WHERE user_id = ?`, limit, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ---- buckets -----------------------------------------------------------

// Bucket is one bucket's record.
type Bucket struct {
	Name    string    `json:"name"`
	OwnerID int64     `json:"ownerId"` // 0: removed
	Created time.Time `json:"created"`
	Shares  []Share   `json:"shares"`
}

// Share is one share of a bucket.
type Share struct {
	Principal s3.Principal `json:"principal"`
	Access    s3.Access    `json:"access"`
}

// Buckets lists every bucket with its shares.
func (s *Store) Buckets(ctx context.Context) ([]Bucket, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT name, COALESCE(owner_id, 0), created_at FROM s3_buckets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var out []Bucket
	idx := map[string]int{}
	for rows.Next() {
		var b Bucket
		var c string
		if err := rows.Scan(&b.Name, &b.OwnerID, &c); err != nil {
			rows.Close()
			return nil, err
		}
		b.Created = store.ParseTime(c)
		b.Shares = []Share{}
		idx[b.Name] = len(out)
		out = append(out, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	srows, err := s.DB.QueryContext(ctx, `SELECT bucket, kind, name, access FROM s3_shares ORDER BY bucket, principal`)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		var b, kind, name, access string
		if err := srows.Scan(&b, &kind, &name, &access); err != nil {
			return nil, err
		}
		if i, ok := idx[b]; ok {
			out[i].Shares = append(out[i].Shares, Share{Principal: s3.Principal{Kind: kind, Name: name}, Access: s3.Access(access)})
		}
	}
	return out, srows.Err()
}

// Bucket reads one bucket (sql.ErrNoRows when none).
func (s *Store) Bucket(ctx context.Context, name string) (*Bucket, error) {
	all, err := s.Buckets(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Name == name {
			return &all[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

// AddBucket records a new bucket.
func (s *Store) AddBucket(ctx context.Context, name string, owner int64) error {
	var o any
	if owner > 0 {
		o = owner
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO s3_buckets (name, owner_id, created_at) VALUES (?, ?, ?)`, name, o, store.Now())
	return err
}

// RemoveBucket forgets a bucket (and its shares).
func (s *Store) RemoveBucket(ctx context.Context, name string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM s3_buckets WHERE name = ?`, name)
	return err
}

// SetOwner gives a bucket to another account.
func (s *Store) SetOwner(ctx context.Context, name string, owner int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE s3_buckets SET owner_id = ? WHERE name = ?`, owner, name)
	return err
}

// SetShares replaces a bucket's shares.
func (s *Store) SetShares(ctx context.Context, name string, shares []Share) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM s3_shares WHERE bucket = ?`, name); err != nil {
		return err
	}
	now := store.Now()
	for _, sh := range shares {
		if _, err := tx.ExecContext(ctx, `INSERT INTO s3_shares (bucket, principal, kind, name, access, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			name, sh.Principal.Key(), sh.Principal.Kind, sh.Principal.Name, string(sh.Access), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- access keys -------------------------------------------------------

// Key is an access key's record (never its secret).
type Key struct {
	AccessKey string     `json:"accessKey"`
	UserID    int64      `json:"userId"`
	Name      string     `json:"name"`
	Created   time.Time  `json:"created"`
	Expires   *time.Time `json:"expires,omitempty"`
}

// Keys lists access keys (uid 0: everyone's).
func (s *Store) Keys(ctx context.Context, uid int64) ([]Key, error) {
	q := `SELECT access_key, user_id, name, created_at, expires_at FROM s3_keys`
	var args []any
	if uid > 0 {
		q += ` WHERE user_id = ?`
		args = append(args, uid)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Key{}
	for rows.Next() {
		var k Key
		var c, e string
		if err := rows.Scan(&k.AccessKey, &k.UserID, &k.Name, &c, &e); err != nil {
			return nil, err
		}
		k.Created = store.ParseTime(c)
		if e != "" {
			t := store.ParseTime(e)
			k.Expires = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AddKey records an access key.
func (s *Store) AddKey(ctx context.Context, k Key) error {
	e := ""
	if k.Expires != nil {
		e = store.FormatTime(*k.Expires)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO s3_keys (access_key, user_id, name, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		k.AccessKey, k.UserID, k.Name, store.Now(), e)
	return err
}

// RemoveKey forgets an access key.
func (s *Store) RemoveKey(ctx context.Context, access string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM s3_keys WHERE access_key = ?`, access)
	return err
}

// KeyOwner is the account an access key belongs to (0 when unknown).
func (s *Store) KeyOwner(ctx context.Context, access string) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT user_id FROM s3_keys WHERE access_key = ?`, access).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// PurgeSQL are the statements that drop what an account held in S3
// storage when its row passes to another directory object (the domain
// purge path, oidc's purgePredecessor): keys and its IAM user go, buckets
// it owned stay without an owner (an administrator decides), and shares
// made to the row's name go, so the new person with that name gets
// nothing the previous one was given (decision 582).
var PurgeSQL = []string{
	`DELETE FROM s3_keys WHERE user_id = ?`,
	`DELETE FROM s3_shares WHERE kind = 'user' AND lower(principal) = 'user:' || lower((SELECT username FROM users WHERE id = ?))`,
	`UPDATE s3_buckets SET owner_id = NULL WHERE owner_id = ?`,
	`DELETE FROM s3_users WHERE user_id = ?`,
	`DELETE FROM s3_suspended WHERE user_id = ?`,
}

// TombstoneSQL records, in the purge transaction, that account row ?
// passed to another person, with the predecessor's anchor ?: the
// predecessor's IAM user and keys are never offered for restore to the
// row's new owner (final check of #63, M1; review of #69).
const TombstoneSQL = `INSERT INTO s3_purged (user_id, from_anchor, at) VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
	ON CONFLICT(user_id, from_anchor) DO UPDATE SET at = excluded.at`

// AnchorRecordedSQL runs (in oidc's CheckAnchor transaction) when an
// anchor ? is recorded for account row ?: a directory object that held the
// row before, lost it and came back (AD's Recycle Bin keeps the
// objectGUID) is that row's again, so the tombstone naming it as a
// predecessor goes. Every other tombstone stays: the people in between
// never match the row's manifest entries. Arguments: user id, anchor.
const AnchorRecordedSQL = `DELETE FROM s3_purged WHERE user_id = ? AND lower(from_anchor) = lower(?) AND from_anchor != ''`

// Purged lists account rows that passed to another person, with every
// predecessor's anchor (s3_purged; "" when none was recorded).
func (s *Store) Purged(ctx context.Context) (map[int64][]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_id, from_anchor FROM s3_purged`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var from string
		if err := rows.Scan(&id, &from); err != nil {
			return nil, err
		}
		out[id] = append(out[id], from)
	}
	return out, rows.Err()
}

// PurgedPending reports whether account row a still carries a
// predecessor's identity: tombstoned and its recorded anchor is none, or
// one of the predecessors' (a non-interactive replace doesn't record the
// new owner's until they sign in). It has no S3 access until then.
func PurgedPending(anchor string, from []string) bool {
	if len(from) == 0 {
		return false
	}
	if anchor == "" {
		return true
	}
	for _, f := range from {
		if f != "" && strings.EqualFold(f, anchor) {
			return true
		}
	}
	return false
}

// ---- suspended domain accounts --------------------------------------------

// Suspend records that the directory said account uid is gone (deleted,
// turned off or replaced): its S3 access stays off, across restarts, until
// Unsuspend (security review of #63, H1).
func (s *Store) Suspend(ctx context.Context, uid int64, reason string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO s3_suspended (user_id, reason, since) VALUES (?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET reason = excluded.reason`, uid, reason, store.Now())
	return err
}

// Unsuspend clears a suspension: only when the directory answered that the
// account is usable.
func (s *Store) Unsuspend(ctx context.Context, uid int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM s3_suspended WHERE user_id = ?`, uid)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Suspended lists the suspended accounts.
func (s *Store) Suspended(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_id FROM s3_suspended`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
