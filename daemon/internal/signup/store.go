package signup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Limits on what sits in the database (decision 591).
const (
	// MaxPending requests wait at once; past it new ones are refused.
	MaxPending = 50
	// MaxPendingPerAddr requests wait from one address (IPv6: one /64).
	MaxPendingPerAddr = 3
	// RequestTTL: a request nobody decided on expires.
	RequestTTL = 30 * 24 * time.Hour
	// ClaimTTL: how long an approved domain account's chosen password waits
	// for its first sign-in.
	ClaimTTL = 30 * 24 * time.Hour
	// KeepClosed: decided and expired requests are kept this long, at most
	// MaxClosed of them.
	KeepClosed = 90 * 24 * time.Hour
	MaxClosed  = 500
)

// Request states.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
	StateExpired  = "expired"
)

// Origins.
const (
	OriginHome   = "home"
	OriginPublic = "public"
)

// Account sources an approval makes.
const (
	SourceLocal  = "local"
	SourceDomain = "domain"
)

// Errors.
var (
	ErrFull       = errors.New("HardlineOS isn't taking new account requests right now; please ask the family's administrator")
	ErrAddrFull   = errors.New("there are already requests waiting from your network; please wait until an administrator has looked at them")
	ErrNotFound   = errors.New("no such account request")
	ErrNotPending = errors.New("the request was already decided on")
	ErrExpired    = errors.New("the request has expired")
)

// Settings are Control Panel › Account requests (decision 590).
type Settings struct {
	// Enabled offers "Request an account" on the sign-in page. Off by
	// default.
	Enabled bool `json:"enabled"`
	// AllowPublic offers it on the sign-in page reached from the internet
	// (Remote Access) too; off: only at home and over NetBird.
	AllowPublic bool `json:"allowPublic"`
}

const settingsKey = "signup.settings"

// Step is how one part of provisioning went.
type Step struct {
	Name   string    `json:"name"`
	Status string    `json:"status"` // running, ok, skipped, failed
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
}

// Step statuses.
const (
	StepRunning = "running"
	StepOK      = "ok"
	StepSkipped = "skipped"
	StepFailed  = "failed"
)

// Request is one account request as administrators see it. The password
// hash and the full address never leave the package.
type Request struct {
	ID            int64      `json:"id"`
	Username      string     `json:"username"`
	DisplayName   string     `json:"displayName"`
	Email         string     `json:"email"`
	Note          string     `json:"note"`
	Origin        string     `json:"origin"`
	From          string     `json:"from"`
	State         string     `json:"state"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	DecidedAt     *time.Time `json:"decidedAt"`
	DecidedBy     string     `json:"decidedBy"`
	RejectReason  string     `json:"rejectReason"`
	FinalUsername string     `json:"finalUsername"`
	AccountSource string     `json:"accountSource"`
	Principal     string     `json:"principal"`
	Groups        []string   `json:"groups"`
	QuotaBytes    *uint64    `json:"quotaBytes"`
	Steps         []Step     `json:"steps"`
	Provisioned   bool       `json:"provisioned"`
	JobID         string     `json:"jobId"`
	Mailed        bool       `json:"mailed"`

	hasHash    bool
	accountRef string
}

// AccountRef is the made account's identity: the local user id or the
// domain account's objectGUID ("" before it's made).
func (r *Request) AccountRef() string { return r.accountRef }

// Store keeps requests in hardyd's database.
type Store struct {
	DB *store.DB
	// Now replaces the clock in tests.
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// LoadSettings reads the settings (off when never saved).
func (s *Store) LoadSettings(ctx context.Context) (Settings, error) {
	var st Settings
	v, err := s.DB.GetSetting(ctx, settingsKey)
	if errors.Is(err, store.ErrNotFound) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return Settings{}, nil // unreadable: off
	}
	return st, nil
}

// SaveSettings stores them.
func (s *Store) SaveSettings(ctx context.Context, st Settings) error {
	b, _ := json.Marshal(st)
	return s.DB.SetSetting(ctx, settingsKey, string(b))
}

// txConn is a connection inside BEGIN IMMEDIATE.
type txConn interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// immediate runs f in one BEGIN IMMEDIATE transaction, so checks and the
// change they allow can't interleave with another request's.
func (s *Store) immediate(ctx context.Context, f func(q txConn) error) error {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	if err := f(conn); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		return err
	}
	return nil
}

// Tidy expires requests past their time and claims past theirs (their
// password hashes go), and forgets closed requests older than KeepClosed
// or beyond the newest MaxClosed. It returns how many requests expired.
func (s *Store) Tidy(ctx context.Context) (int, error) {
	var n int
	err := s.immediate(ctx, func(q txConn) error {
		var err error
		n, err = tidy(ctx, q, s.now())
		return err
	})
	return n, err
}

func tidy(ctx context.Context, q txConn, now time.Time) (int, error) {
	ts := store.FormatTime(now)
	res, err := q.ExecContext(ctx, `UPDATE signup_requests SET state = 'expired', password_hash = '', decided_at = ?, updated_at = ?
		WHERE state = 'pending' AND expires_at <= ?`, ts, ts, ts)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := q.ExecContext(ctx, `DELETE FROM signup_claims WHERE expires_at <= ?`, ts); err != nil {
		return 0, err
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM signup_requests WHERE state IN ('rejected', 'expired') AND updated_at <= ?`,
		store.FormatTime(now.Add(-KeepClosed))); err != nil {
		return 0, err
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM signup_requests WHERE state != 'pending' AND id NOT IN
		(SELECT id FROM signup_requests WHERE state != 'pending' ORDER BY id DESC LIMIT ?)`, MaxClosed); err != nil {
		return 0, err
	}
	return int(n), nil
}

// New is a request as checked by the API.
type New struct {
	Username     string
	DisplayName  string
	Email        string
	Note         string
	PasswordHash string
	AddrKey      string
	AddrCoarse   string
	Origin       string
}

// Create stores a pending request, refusing it past the caps (ErrFull,
// ErrAddrFull) or when another pending request has a name that looks the
// same (ErrNameUnavailable). The checks and the insert are one
// transaction.
func (s *Store) Create(ctx context.Context, n New) (*Request, error) {
	if !strings.HasPrefix(n.PasswordHash, "$argon2id$") {
		return nil, errors.New("a request needs a password hash")
	}
	if n.Origin != OriginHome && n.Origin != OriginPublic {
		return nil, errors.New("unknown origin")
	}
	now := s.now()
	var id int64
	err := s.immediate(ctx, func(q txConn) error {
		if _, err := tidy(ctx, q, now); err != nil {
			return err
		}
		var total, mine int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(addr_key = ?), 0) FROM signup_requests WHERE state = 'pending'`, n.AddrKey).
			Scan(&total, &mine); err != nil {
			return err
		}
		if total >= MaxPending {
			return ErrFull
		}
		if mine >= MaxPendingPerAddr {
			return ErrAddrFull
		}
		sk := Skeleton(n.Username)
		var clash int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM signup_requests WHERE state = 'pending' AND skeleton = ?`, sk).Scan(&clash); err != nil {
			return err
		}
		if clash > 0 {
			return ErrNameUnavailable
		}
		ts := store.FormatTime(now)
		res, err := q.ExecContext(ctx, `INSERT INTO signup_requests (username, skeleton, display_name, email, note, password_hash,
			addr_key, addr_coarse, origin, state, created_at, expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
			n.Username, sk, n.DisplayName, n.Email, n.Note, n.PasswordHash, n.AddrKey, n.AddrCoarse, n.Origin,
			ts, store.FormatTime(now.Add(RequestTTL)), ts)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return ErrNameUnavailable
			}
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

const requestCols = `id, username, display_name, email, note, password_hash != '', addr_coarse, origin, state, created_at, expires_at,
	decided_at, decided_by, reject_reason, final_username, account_source, principal, groups, quota_bytes, steps, account_ref,
	provisioned, job_id, mailed`

func scanRequest(row interface{ Scan(...any) error }) (*Request, error) {
	var r Request
	var created, expires, groups, steps string
	var decided sql.NullString
	var quota sql.NullInt64
	var hasHash, provisioned, mailed int
	if err := row.Scan(&r.ID, &r.Username, &r.DisplayName, &r.Email, &r.Note, &hasHash, &r.From, &r.Origin, &r.State,
		&created, &expires, &decided, &r.DecidedBy, &r.RejectReason, &r.FinalUsername, &r.AccountSource, &r.Principal,
		&groups, &quota, &steps, &r.accountRef, &provisioned, &r.JobID, &mailed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.hasHash, r.Provisioned, r.Mailed = hasHash != 0, provisioned != 0, mailed != 0
	r.CreatedAt, r.ExpiresAt = store.ParseTime(created), store.ParseTime(expires)
	if decided.Valid && decided.String != "" {
		t := store.ParseTime(decided.String)
		r.DecidedAt = &t
	}
	if quota.Valid && quota.Int64 >= 0 {
		v := uint64(quota.Int64)
		r.QuotaBytes = &v
	}
	_ = json.Unmarshal([]byte(groups), &r.Groups)
	_ = json.Unmarshal([]byte(steps), &r.Steps)
	if r.Groups == nil {
		r.Groups = []string{}
	}
	if r.Steps == nil {
		r.Steps = []Step{}
	}
	return &r, nil
}

// Get returns one request.
func (s *Store) Get(ctx context.Context, id int64) (*Request, error) {
	return scanRequest(s.DB.QueryRowContext(ctx, `SELECT `+requestCols+` FROM signup_requests WHERE id = ?`, id))
}

// List returns requests in one state ("" for all), newest first.
func (s *Store) List(ctx context.Context, state string) ([]*Request, error) {
	if _, err := s.Tidy(ctx); err != nil {
		return nil, err
	}
	q := `SELECT ` + requestCols + ` FROM signup_requests`
	var args []any
	if state != "" {
		q += ` WHERE state = ?`
		args = append(args, state)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY id DESC LIMIT 1000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Request{}
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PendingNames are the usernames of pending requests other than except.
func (s *Store) PendingNames(ctx context.Context, except int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT username FROM signup_requests WHERE state = 'pending' AND id != ?`, except)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TakenNames are the final usernames of approved requests other than
// except (their accounts may not be made yet).
func (s *Store) TakenNames(ctx context.Context, except int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT final_username FROM signup_requests WHERE state = 'approved' AND id != ? AND final_username != ''`, except)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Decision is what an approving administrator chose.
type Decision struct {
	Username   string
	Source     string // SourceLocal or SourceDomain
	Principal  string
	Groups     []string
	QuotaBytes *uint64
	By         string
}

// Approve turns a pending request that hasn't expired into an approved
// one, exactly once: a second approval, an approval after expiry, or one
// racing a rejection gets ErrNotPending or ErrExpired and changes
// nothing. Another pending or approved request whose name looks like the
// chosen one is ErrNameUnavailable.
func (s *Store) Approve(ctx context.Context, id int64, d Decision) (*Request, error) {
	if d.Source != SourceLocal && d.Source != SourceDomain {
		return nil, errors.New("unknown account source")
	}
	groups, _ := json.Marshal(nonNil(d.Groups))
	now := s.now()
	err := s.immediate(ctx, func(q txConn) error {
		if _, err := tidy(ctx, q, now); err != nil {
			return err
		}
		var state, hash string
		err := q.QueryRowContext(ctx, `SELECT state, password_hash FROM signup_requests WHERE id = ?`, id).Scan(&state, &hash)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case state == StateExpired:
			return ErrExpired
		case state != StatePending:
			return ErrNotPending
		case hash == "":
			return errors.New("the request has no password any more; ask for a new request")
		}
		sk := Skeleton(d.Username)
		var clash int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM signup_requests WHERE id != ? AND
			((state = 'pending' AND skeleton = ?) OR (state = 'approved' AND final_username = ?))`, id, sk, d.Username).Scan(&clash); err != nil {
			return err
		}
		if clash > 0 {
			return ErrNameUnavailable
		}
		var quota any
		if d.QuotaBytes != nil {
			quota = int64(*d.QuotaBytes)
		}
		ts := store.FormatTime(now)
		res, err := q.ExecContext(ctx, `UPDATE signup_requests SET state = 'approved', decided_at = ?, decided_by = ?, final_username = ?,
			account_source = ?, principal = ?, groups = ?, quota_bytes = ?, steps = '[]', updated_at = ?
			WHERE id = ? AND state = 'pending' AND expires_at > ?`,
			ts, d.By, d.Username, d.Source, d.Principal, string(groups), quota, ts, id, ts)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotPending
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// Rename changes an approved request's username before its account is
// made (a retry after the name was taken). It refuses once the account
// exists.
func (s *Store) Rename(ctx context.Context, id int64, username, principal string) error {
	return s.immediate(ctx, func(q txConn) error {
		var state, ref string
		if err := q.QueryRowContext(ctx, `SELECT state, account_ref FROM signup_requests WHERE id = ?`, id).Scan(&state, &ref); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if state != StateApproved || ref != "" {
			return errors.New("the account was already made; its name can't change here")
		}
		var clash int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM signup_requests WHERE id != ? AND
			((state = 'pending' AND skeleton = ?) OR (state = 'approved' AND final_username = ?))`, id, Skeleton(username), username).Scan(&clash); err != nil {
			return err
		}
		if clash > 0 {
			return ErrNameUnavailable
		}
		_, err := q.ExecContext(ctx, `UPDATE signup_requests SET final_username = ?, principal = ?, steps = '[]', updated_at = ? WHERE id = ?`,
			username, principal, store.Now(), id)
		return err
	})
}

// Reject closes a pending request (its password hash goes), exactly once.
func (s *Store) Reject(ctx context.Context, id int64, reason, by string) (*Request, error) {
	now := s.now()
	err := s.immediate(ctx, func(q txConn) error {
		if _, err := tidy(ctx, q, now); err != nil {
			return err
		}
		var state string
		err := q.QueryRowContext(ctx, `SELECT state FROM signup_requests WHERE id = ?`, id).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state == StateExpired {
			return ErrExpired
		}
		ts := store.FormatTime(now)
		res, err := q.ExecContext(ctx, `UPDATE signup_requests SET state = 'rejected', password_hash = '', decided_at = ?, decided_by = ?,
			reject_reason = ?, updated_at = ? WHERE id = ? AND state = 'pending'`, ts, by, reason, ts, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotPending
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// SetJob records the job working on a request.
func (s *Store) SetJob(ctx context.Context, id int64, job string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE signup_requests SET job_id = ?, updated_at = ? WHERE id = ?`, job, store.Now(), id)
	return err
}

// saveSteps records the steps and whether every one is done.
func (s *Store) saveSteps(ctx context.Context, id int64, steps []Step, provisioned bool) error {
	b, _ := json.Marshal(steps)
	_, err := s.DB.ExecContext(ctx, `UPDATE signup_requests SET steps = ?, provisioned = ?, updated_at = ? WHERE id = ?`,
		string(b), boolInt(provisioned), store.Now(), id)
	return err
}

// passwordHash returns the request's hash ("" once handed on).
func (s *Store) passwordHash(ctx context.Context, id int64) (string, error) {
	var h string
	err := s.DB.QueryRowContext(ctx, `SELECT password_hash FROM signup_requests WHERE id = ?`, id).Scan(&h)
	return h, err
}

// accountMadeLocal records the local account's id and drops the hash (it
// lives in the account now).
func (s *Store) accountMadeLocal(ctx context.Context, id, uid int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE signup_requests SET account_ref = ?, password_hash = '', updated_at = ? WHERE id = ?`,
		fmt.Sprint(uid), store.Now(), id)
	return err
}

// accountMadeDomain records the domain account's objectGUID and moves the
// hash into a claim for its first sign-in, in one transaction.
func (s *Store) accountMadeDomain(ctx context.Context, id int64, account, guid string) error {
	now := s.now()
	return s.immediate(ctx, func(q txConn) error {
		var hash string
		if err := q.QueryRowContext(ctx, `SELECT password_hash FROM signup_requests WHERE id = ?`, id).Scan(&hash); err != nil {
			return err
		}
		if hash != "" && guid != "" {
			if _, err := q.ExecContext(ctx, `INSERT INTO signup_claims (account, guid, request_id, password_hash, expires_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(account) DO UPDATE SET guid = excluded.guid, request_id = excluded.request_id, password_hash = excluded.password_hash, expires_at = excluded.expires_at`,
				strings.ToLower(account), strings.ToLower(guid), id, hash, store.FormatTime(now.Add(ClaimTTL))); err != nil {
				return err
			}
		}
		_, err := q.ExecContext(ctx, `UPDATE signup_requests SET account_ref = ?, password_hash = '', updated_at = ? WHERE id = ?`,
			guid, store.FormatTime(now), id)
		return err
	})
}

// markMailed records that the decision e-mail went.
func (s *Store) markMailed(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE signup_requests SET mailed = 1, updated_at = ? WHERE id = ?`, store.Now(), id)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
