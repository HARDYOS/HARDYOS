package oidc

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Why a person can't sign in to an app.
var (
	ErrLocalAccountsOff = errors.New("HardlineOS accounts can't sign in to apps here; sign in with your domain account (DOMAIN\\name)")
	ErrNotInGroups      = errors.New("your account isn't in a group allowed to use this app; ask an administrator")
	ErrNoSubject        = errors.New("the domain controller on this server isn't answering, so your account can't be confirmed; try again in a moment")
)

// allowed checks that u may use client c: local accounts only when they're
// turned on; members of the client's groups when it has any.
func (p *Provider) allowed(ctx context.Context, c *Client, u *auth.User) error {
	if c.Disabled {
		return errors.New("this app is turned off")
	}
	if u.IdentitySource() != auth.SourceDomain && !p.loadSettings(ctx).localAccounts {
		return ErrLocalAccountsOff
	}
	if c.ManagedBy != "" && p.cfg.ManagedAccess != nil {
		if err := p.cfg.ManagedAccess(ctx, c.ManagedBy, u); err != nil {
			return err
		}
	}
	if len(c.AllowedGroups) == 0 {
		return nil
	}
	for _, g := range c.AllowedGroups {
		if u.Matches(auth.PrincipalGroup, g) {
			return nil
		}
	}
	return ErrNotInGroups
}

// subjectFor returns the stable subject (sub) for u, recording it the
// first time: a domain account's objectGUID (its SID with an older
// directory helper), which survives renames; a random value for a local
// account. If the directory says the account's GUID changed (the account
// was deleted and another made with the same name), everything of the old
// person ends (CheckAnchor); interactive (the password was just typed) the
// new one gets its own subject, otherwise (an older sign-in session in
// this browser) auth.ErrAccountReplaced.
func (p *Provider) subjectFor(ctx context.Context, u *auth.User, interactive bool) (string, error) {
	db := p.cfg.DB
	var cur string
	err := db.QueryRowContext(ctx, `SELECT sub FROM oidc_subjects WHERE user_id = ?`, u.ID).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if u.IdentitySource() != auth.SourceDomain {
		if cur != "" {
			return cur, nil
		}
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		sub := "local-" + base64.RawURLEncoding.EncodeToString(b)
		if _, err := db.ExecContext(ctx, `INSERT INTO oidc_subjects (user_id, sub) VALUES (?, ?)`, u.ID, sub); err != nil {
			return "", err
		}
		return sub, nil
	}
	guid := p.domainGUID(ctx, u)
	if guid == "" {
		if cur != "" {
			return cur, nil // the directory can't be asked: keep what we know
		}
		return "", ErrNoSubject
	}
	if err := p.CheckAnchor(ctx, u, guid, interactive); err != nil {
		return "", err
	}
	if err := db.QueryRowContext(ctx, `SELECT sub FROM oidc_subjects WHERE user_id = ?`, u.ID).Scan(&cur); err != nil {
		return "", err
	}
	return cur, nil
}

// RecordedAnchor implements auth.IdentityAnchor: the anchor recorded for
// uid ("" when none).
func (p *Provider) RecordedAnchor(ctx context.Context, uid int64) (string, error) {
	var guid string
	err := p.cfg.DB.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, uid).Scan(&guid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return guid, err
}

// CheckAnchor implements auth.IdentityAnchor with oidc_subjects: the
// directory object (GUID, else SID) each domain account row belongs to.
// A row without one gets anchor. Another anchor means the name was given
// to another person: their predecessor's desktop and app sessions, app
// sign-ins (grants, tokens), provider sessions and consents all end; then,
// interactive, the row is the new person's (new subject), otherwise
// auth.ErrAccountReplaced.
func (p *Provider) CheckAnchor(ctx context.Context, u *auth.User, anchor string, interactive bool) error {
	if u == nil || anchor == "" || u.IdentitySource() != auth.SourceDomain {
		return nil
	}
	db := p.cfg.DB
	var cur, curGUID string
	err := db.QueryRowContext(ctx, `SELECT sub, guid FROM oidc_subjects WHERE user_id = ?`, u.ID).Scan(&cur, &curGUID)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	case err == nil && curGUID == anchor:
		if interactive {
			// A non-interactive replace keeps the predecessor's anchor
			// recorded; when that same object signs in again (it came back
			// before anyone else signed in), its tombstone goes as below.
			if _, err := db.ExecContext(ctx, `DELETE FROM s3_purged WHERE user_id = ? AND lower(from_anchor) = lower(?) AND from_anchor != ''`, u.ID, anchor); err != nil {
				return err
			}
		}
		p.anchorConfirmed(u.ID)
		return nil
	}
	// Changing the anchor changes whose second factors these are: under
	// the account's factor lock (taken before the transaction, as every
	// factor change does), so no enrollment or registration lands between
	// the purge and the end of the old sessions (decision 541).
	unlock := auth.LockFactors(u.ID)
	defer unlock()
	switch {
	case err == nil && curGUID == "" && !strings.HasPrefix(cur, "local-"):
		// Recorded before anchors were kept: this is the one. Passkeys made
		// before then were made under no anchor, and a passkey only works
		// under the anchor recorded when it was made: they go.
		var removed int64
		err := auth.ImmediateTx(ctx, db, func(q auth.TxConn) error {
			if _, err := q.ExecContext(ctx, `UPDATE oidc_subjects SET guid = ? WHERE user_id = ?`, anchor, u.ID); err != nil {
				return err
			}
			res, err := q.ExecContext(ctx, `DELETE FROM user_webauthn WHERE user_id = ? AND anchor = ''`, u.ID)
			if err != nil {
				return err
			}
			removed, _ = res.RowsAffected()
			_, err = q.ExecContext(ctx, `DELETE FROM user_webauthn_handles WHERE user_id = ? AND NOT EXISTS (SELECT 1 FROM user_webauthn WHERE user_id = ?)`, u.ID, u.ID)
			return err
		})
		if err != nil {
			return err
		}
		if removed > 0 {
			p.audit(ctx, "", u, "auth.passkey.remove", u.Username, audit.Success,
				fmt.Sprintf("%d passkeys made before the account's directory object was recorded were removed; add them again", removed))
		}
		return nil
	}
	replaced := err == nil
	if replaced && curGUID != "" && p.cfg.Passkeys != nil {
		// The predecessor's passkeys shared across the cluster go from
		// every server first, in the same logical operation; when the
		// cluster can't be reached nothing changes (fail closed, decision
		// 558).
		if err := p.cfg.Passkeys.PurgeAnchor(ctx, curGUID); err != nil {
			return fmt.Errorf("removing the previous owner's passkeys from the cluster: %w", err)
		}
	}
	err = auth.ImmediateTx(ctx, db, func(q auth.TxConn) error {
		if replaced {
			// Another person with the same name: nothing of the old one
			// carries over. Everything they held goes in this transaction, or
			// nothing changes (fail closed).
			if err := p.purgePredecessor(ctx, q, u, curGUID); err != nil {
				return err
			}
			if !interactive {
				return nil
			}
		}
		// A row of a forgotten-and-recreated users row with this GUID goes.
		if _, err := q.ExecContext(ctx, `DELETE FROM oidc_subjects WHERE sub = ? OR user_id = ?`, anchor, u.ID); err != nil {
			return err
		}
		// This object holds the row again (an account that came back with
		// its objectGUID, e.g. from AD's Recycle Bin, after the name was
		// someone else's): the tombstone naming it as a predecessor goes, so
		// the row isn't kept from S3 for good. The other tombstones stay, so
		// the people in between never match (as manage.AnchorRecordedSQL).
		if _, err := q.ExecContext(ctx, `DELETE FROM s3_purged WHERE user_id = ? AND lower(from_anchor) = lower(?) AND from_anchor != ''`, u.ID, anchor); err != nil {
			return err
		}
		_, err := q.ExecContext(ctx, `INSERT INTO oidc_subjects (user_id, sub, guid) VALUES (?, ?, ?)`, u.ID, anchor, anchor)
		return err
	})
	if err != nil {
		return err
	}
	if replaced {
		p.predecessorEnded(ctx, u)
		if !interactive {
			return auth.ErrAccountReplaced
		}
	}
	p.anchorConfirmed(u.ID)
	return nil
}

// purgePredecessor removes, in q's transaction, everything a domain
// account row's previous owner held: app sign-ins (grants and tokens),
// consents, provider sessions, app passwords, and every second factor
// (passkeys, the authenticator app with its pending setup, setup code and
// notices, recovery codes, the record of wrong codes). The new owner then
// starts like any account: administrators must set up two-factor sign-in,
// others may (decision 541).
func (p *Provider) purgePredecessor(ctx context.Context, q auth.TxConn, u *auth.User, fromAnchor string) error {
	if _, err := revokeWhere(ctx, q, p.now(), `user_id = ?`, u.ID); err != nil {
		return err
	}
	// Copies of shared passkeys of the predecessor that are still here
	// never come back to this row and leave the cluster as soon as it can
	// be reached (they were purged first when it could; decision 558).
	if _, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO passkey_sync_pending (anchor, created_at)
		SELECT DISTINCT anchor, ? FROM user_webauthn WHERE user_id = ? AND synced = 1 AND anchor != ''`, store.FormatTime(p.now()), u.ID); err != nil {
		return err
	}
	for _, stmt := range []string{
		`DELETE FROM oidc_consents WHERE user_id = ?`,
		`DELETE FROM oidc_browser_sessions WHERE user_id = ?`,
		`DELETE FROM app_passwords WHERE user_id = ?`,
		`DELETE FROM user_webauthn WHERE user_id = ?`,
		`DELETE FROM user_webauthn_handles WHERE user_id = ?`,
		`DELETE FROM user_recovery_codes WHERE user_id = ?`,
		`DELETE FROM user_totp_failures WHERE user_id = ?`,
		`DELETE FROM user_totp WHERE user_id = ?`,
		// S3 storage (decision 582, as s3/manage.PurgeSQL): the previous
		// owner's access keys and IAM user go (hardyd's reconcile removes
		// them from RustFS), shares made to the name go, and buckets it
		// owned stay without an owner for an administrator to decide.
		`DELETE FROM s3_keys WHERE user_id = ?`,
		`DELETE FROM s3_shares WHERE kind = 'user' AND lower(principal) = 'user:' || lower((SELECT username FROM users WHERE id = ?))`,
		`UPDATE s3_buckets SET owner_id = NULL WHERE owner_id = ?`,
		`DELETE FROM s3_users WHERE user_id = ?`,
		`DELETE FROM s3_suspended WHERE user_id = ?`,
		`DELETE FROM pdf_signatures WHERE user_id = ?`,
	} {
		if _, err := q.ExecContext(ctx, stmt, u.ID); err != nil {
			return err
		}
	}
	// A tombstone with the predecessor's anchor (as manage.TombstoneSQL):
	// their IAM user and keys are never offered for restore to the new
	// owner, and the row has no S3 access until the new owner's anchor is
	// recorded. oidc_subjects keeps its guid (a non-interactive replace
	// records the new one at the next sign-in).
	if _, err := q.ExecContext(ctx, `INSERT INTO s3_purged (user_id, from_anchor, at) VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
	ON CONFLICT(user_id, from_anchor) DO UPDATE SET at = excluded.at`, u.ID, fromAnchor); err != nil {
		return err
	}
	return nil
}

// predecessorEnded ends the previous owner's desktop and app sessions
// (and, through EndSessions, WebDAV's remembered sign-ins) and audits the
// change, once purgePredecessor's transaction is in. The caller holds the
// account's factor lock.
func (p *Provider) predecessorEnded(ctx context.Context, u *auth.User) {
	if p.cfg.EndSessions != nil {
		p.cfg.EndSessions(ctx, u.ID)
	}
	if p.cfg.AccountReplaced != nil {
		p.cfg.AccountReplaced(ctx, u.ID, u.Username)
	}
	p.mu.Lock()
	delete(p.anchorOK, u.ID)
	p.mu.Unlock()
	p.audit(ctx, "", u, "oidc.subject.change", u.Username, audit.Success,
		"the domain account was replaced by another with the same name; the previous one's sessions, app sign-ins, app passwords and S3 access keys were ended, its buckets were left without an owner, and its passkeys and second factors (authenticator app, recovery codes, setup code) were removed, as were its saved signatures, and its document signing certificates are revoked")
}

// anchorFresh is how long a confirmed anchor isn't looked up again.
const anchorFresh = 30 * time.Second

func (p *Provider) anchorConfirmed(id int64) {
	p.mu.Lock()
	p.anchorOK[id] = p.now()
	if len(p.anchorOK) > 10000 {
		for k, t := range p.anchorOK {
			if p.now().Sub(t) > anchorFresh {
				delete(p.anchorOK, k)
			}
		}
	}
	p.mu.Unlock()
}

// checkAnchorNow asks the directory for u's anchor (at most every 30
// seconds per person) and compares it with the recorded one.
func (p *Provider) checkAnchorNow(ctx context.Context, u *auth.User) error {
	if u.IdentitySource() != auth.SourceDomain {
		return nil
	}
	p.mu.Lock()
	t, ok := p.anchorOK[u.ID]
	p.mu.Unlock()
	if ok && p.now().Sub(t) < anchorFresh {
		return nil
	}
	guid := p.domainGUID(ctx, u)
	if guid == "" {
		return nil // can't be asked: the groups refresh decides
	}
	return p.CheckAnchor(ctx, u, guid, false)
}

// domainGUID asks the directory for u's objectGUID (or SID); "" when it
// can't be asked.
func (p *Provider) domainGUID(ctx context.Context, u *auth.User) string {
	d := p.cfg.SignIn.Domain
	if d == nil {
		return ""
	}
	_, name, ok := strings.Cut(u.IdentityPrincipal(), `\`)
	if !ok {
		return ""
	}
	a, err := d.Account(ctx, name)
	if err != nil || a == nil || !a.Exists {
		return ""
	}
	return auth.AccountAnchor(a)
}

// userForSubject loads the account behind a subject, checking it may still
// sign in (LoadUser refreshes a domain account's groups like the desktop).
// UserForSubject is the account behind a subject this provider issued, if
// it may still sign in (Remote Access's app gateway signs people in to
// published apps through the provider and needs the account).
func (p *Provider) UserForSubject(ctx context.Context, sub string) (*auth.User, error) {
	return p.userForSubject(ctx, sub)
}

func (p *Provider) userForSubject(ctx context.Context, sub string) (*auth.User, error) {
	var id int64
	if err := p.cfg.DB.QueryRowContext(ctx, `SELECT user_id FROM oidc_subjects WHERE sub = ?`, sub).Scan(&id); err != nil {
		return nil, errors.New("unknown subject")
	}
	u, err := p.cfg.LoadUser(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, auth.ErrDisabledHere
	}
	if u.IdentitySource() != auth.SourceDomain && !p.loadSettings(ctx).localAccounts {
		return nil, ErrLocalAccountsOff
	}
	// The subject was the directory object it was issued for; if the name
	// now belongs to another one, the subject is no one's.
	if err := p.checkAnchorNow(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// fillUserinfo sets the claims for u:
//
//	profile: name, preferred_username (alice), groups, hardyos_admin
//	email:   email, email_verified
//	groups:  groups (HOME\Family, ...), hardyos_admin
//
// A domain account without an email address in the directory gets its
// user principal name (alice@home.example.net), marked unverified.
func (p *Provider) fillUserinfo(ctx context.Context, info *oidc.UserInfo, u *auth.User, sub string, scopes []string) {
	info.Subject = sub
	short := u.IdentityPrincipal()
	if _, n, ok := strings.Cut(short, `\`); ok {
		short = n
	}
	if slices.Contains(scopes, oidc.ScopeProfile) {
		info.Name = u.DisplayName
		if info.Name == "" {
			info.Name = short
		}
		info.PreferredUsername = short
	}
	if slices.Contains(scopes, oidc.ScopeEmail) {
		switch {
		case u.Email != "":
			info.Email = u.Email
			info.EmailVerified = true
		case u.IdentitySource() == auth.SourceDomain:
			if d := p.cfg.SignIn.Domain; d != nil {
				if di, err := d.Info(ctx); err == nil && di != nil && di.DNS != "" {
					info.Email = strings.ToLower(short + "@" + di.DNS)
					info.AppendClaims("email_verified", false)
				}
			}
		}
	}
	if slices.Contains(scopes, ScopeGroups) || slices.Contains(scopes, oidc.ScopeProfile) {
		groups := u.IdentityGroups()
		if groups == nil {
			groups = []string{}
		}
		info.AppendClaims("groups", groups)
		info.AppendClaims(ClaimAdmin, u.IsAdmin())
	}
	if slices.Contains(scopes, ScopePhotos) {
		role := "user"
		if u.IsAdmin() {
			role = "admin"
		}
		label := StorageLabel(short)
		info.AppendClaims(ClaimPhotosRole, role)
		info.AppendClaims(ClaimStorageLabel, label)
		// Only HardlineOS's own accounts get a placeholder: a domain account
		// without an address has none (Immich then refuses it), so a
		// placeholder can never name one account in one place and another
		// elsewhere.
		if slices.Contains(scopes, oidc.ScopeEmail) && info.Email == "" && u.IdentitySource() != auth.SourceDomain {
			info.Email = PlaceholderEmail(label)
			info.AppendClaims("email_verified", false)
		}
	}
}

// PlaceholderDomain is the domain of placeholder addresses. Addresses
// HardlineOS gives its own Immich accounts are in other .invalid domains, so
// no placeholder can be one of them.
const PlaceholderDomain = "local.hardyos.invalid"

// PlaceholderEmail is the address a HardlineOS account without one has in
// apps that need an address to tell people apart (Immich):
// <label>@local.hardyos.invalid (.invalid never resolves, RFC 2606).
func PlaceholderEmail(label string) string { return label + "@" + PlaceholderDomain }

// reservedLabels are storage labels of HardlineOS's own Immich accounts and
// Immich's first administrator.
var reservedLabels = map[string]bool{"admin": true, "family": true, "user": true}

// StorageLabel turns an account's short name into a folder name: lower
// case letters, digits, '.', '_' and '-' (anything else becomes '-'), at
// most 64 characters, never starting or ending with '.'. Labels HardlineOS's
// own accounts use (admin, family, hardyos*, unlinked*) get a "u-" prefix.
func StorageLabel(short string) string {
	l := storageLabel(short)
	if reservedLabels[l] || strings.HasPrefix(l, "hardyos") || strings.HasPrefix(l, "unlinked") {
		l = "u-" + l
		if len(l) > 64 {
			l = l[:64]
		}
	}
	return l
}

func storageLabel(short string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(short) {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		out = "user"
	}
	return out
}

// AppProfile is what a sign-in with the Photos scope tells an app about a
// person, for setting their account up before they first sign in.
type AppProfile struct {
	Subject      string `json:"subject"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	StorageLabel string `json:"storageLabel"`
	Admin        bool   `json:"admin"`
}

// ProfileFor returns u's AppProfile, recording a subject for u if it has
// none yet (a domain account's needs the directory).
func (p *Provider) ProfileFor(ctx context.Context, u *auth.User) (*AppProfile, error) {
	sub, err := p.subjectFor(ctx, u, false)
	if err != nil {
		return nil, err
	}
	info := new(oidc.UserInfo)
	p.fillUserinfo(ctx, info, u, sub, []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, ScopePhotos})
	label, _ := info.Claims[ClaimStorageLabel].(string)
	email := strings.ToLower(strings.TrimSpace(info.Email))
	if email == "" {
		return nil, ErrNoEmail
	}
	return &AppProfile{Subject: sub, Email: email, Name: info.Name, StorageLabel: label, Admin: u.IsAdmin()}, nil
}

// ErrNoEmail: a domain account with no e-mail address (and no domain DNS
// name for its user principal name) can't be given to an app that tells
// people apart by address.
var ErrNoEmail = errors.New("the account has no e-mail address (set one in the domain)")

// SubjectOf is the subject a sign-in gives u, if it has one already
// (empty otherwise; nothing is recorded).
func (p *Provider) SubjectOf(ctx context.Context, u *auth.User) string {
	return p.subjectOf(ctx, u.ID)
}
