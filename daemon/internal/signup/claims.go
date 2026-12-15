package signup

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// A domain account made from a request starts with a long random password
// nobody is told. The hash of the password the person asked for waits in
// signup_claims; the first sign-in whose password matches it sets that
// password in the domain (through the same root operation as an
// administrator's reset) and the claim goes. Nothing reversible is ever
// stored (decision 591).

// Claim is a waiting claim.
type Claim struct {
	Account string
	// GUID is the objectGUID of the account the request made: the claim
	// is only ever for that directory object, never for a later account
	// under the same name.
	GUID      string
	RequestID int64
}

// MatchClaim reports whether pw is the password asked for by the request
// that made the domain account (sAMAccountName, any case). A wrong
// password, no claim or an expired one: ok is false. The check is a full
// Argon2id verification.
func (s *Store) MatchClaim(ctx context.Context, account, pw string) (*Claim, bool) {
	acct := strings.ToLower(strings.TrimSpace(account))
	var c Claim
	var hash, expires string
	err := s.DB.QueryRowContext(ctx, `SELECT account, guid, request_id, password_hash, expires_at FROM signup_claims WHERE account = ?`, acct).
		Scan(&c.Account, &c.GUID, &c.RequestID, &hash, &expires)
	if err != nil {
		return nil, false
	}
	if c.GUID == "" || !s.now().Before(store.ParseTime(expires)) {
		return nil, false
	}
	if !auth.VerifyPassword(pw, hash) {
		return nil, false
	}
	return &c, true
}

// HasClaim reports whether a claim waits for account.
func (s *Store) HasClaim(ctx context.Context, account string) bool {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM signup_claims WHERE account = ? AND expires_at > ?`,
		strings.ToLower(strings.TrimSpace(account)), store.FormatTime(s.now())).Scan(&n)
	return err == nil && n > 0
}

// DropClaim removes account's claim (used, or the account went).
func (s *Store) DropClaim(ctx context.Context, account string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM signup_claims WHERE account = ?`, strings.ToLower(strings.TrimSpace(account)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}
