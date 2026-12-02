package auth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Passkeys shared across the cluster (decisions 550-559,
// docs/plans/cluster-passkeys.md): this server's side. A shared passkey
// lives in the cluster's replicated state; this server keeps a copy of
// it (a user_webauthn row with synced = 1) for the domain account row
// whose recorded directory anchor is the passkey's, and only while it
// takes part under the shared base. Every check and policy that reads
// user_webauthn sees the copies; every change to one is a cluster-state
// change made through Cluster and committed before it counts; only
// ApplySynced writes them.

func (p *Passkeys) clusterReady() error {
	if p.Cluster == nil {
		return ErrPasskeyClusterDown
	}
	return nil
}

// usedShared accepts an assertion of a shared passkey only once the
// cluster did: the use goes through the log, so a passkey removed or
// turned off on any member, or a counter some member already saw, is
// refused here too, and a server that can't reach the cluster refuses it
// (decision 555).
func (p *Passkeys) usedShared(ctx context.Context, uid int64, row *pkRow, cred *webauthn.Credential, o Origin, passwordless bool, _ string) (*Passkey, error) {
	if p.Cluster == nil {
		return nil, ErrPasskeyStale
	}
	err := p.Cluster.Used(ctx, row.credID, row.anchor, cred.Authenticator.SignCount, passwordless)
	if errors.Is(err, ErrPasskeyCloned) {
		_ = p.Cluster.Sync(ctx)
		if p.Notify != nil {
			p.Notify(context.WithoutCancel(ctx), PasskeyEvent{UserID: uid, Passkey: row.name, Kind: "clone_warning", IP: o.IP})
		}
		return nil, ErrPasskeyCloned
	}
	if err != nil {
		return nil, err
	}
	_ = p.Cluster.Sync(ctx)
	// Where it was used from stays on this server (never in the cluster's
	// state).
	_, _ = p.DB.ExecContext(ctx, `UPDATE user_webauthn SET last_used_ip = ? WHERE credential_id = ? AND user_id = ?`, clip(o.IP, 64), row.credID, uid)
	return p.byCredential(ctx, uid, row.credID)
}

// removeShared removes one of u's shared passkeys from every server (the
// caller holds the account's factor lock). An administrator without an
// authenticator app or a passkey of this server's own that works keeps
// at least one working shared passkey: the cluster checks that in the
// same entry that removes it, so two members can't each remove one of
// the last two (decision 556).
func (p *Passkeys) removeShared(ctx context.Context, u *User, r *pkRow, rpID string) error {
	if err := p.clusterReady(); err != nil {
		return err
	}
	keepOne := false
	if u.IsAdmin() {
		var totp, own int
		if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled_at IS NOT NULL AND secret IS NOT NULL`, u.ID).Scan(&totp); err != nil {
			return err
		}
		if rpID != "" {
			if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ? AND rp_id = ? AND clone_warning_at IS NULL AND synced = 0`,
				u.ID, rpID).Scan(&own); err != nil {
				return err
			}
		}
		keepOne = totp == 0 && own == 0
	}
	if err := p.Cluster.Remove(ctx, r.anchor, [][]byte{r.credID}, keepOne); err != nil {
		return err
	}
	return p.Cluster.Sync(ctx)
}

// PurgeUser removes every shared passkey of uid's directory object from
// the cluster (an administrator removing all of an account's passkeys, a
// two-factor reset), committed before anything changes here; an error
// changes nothing (decision 554).
func (p *Passkeys) PurgeUser(ctx context.Context, uid int64) error {
	if p.Cluster == nil {
		return nil
	}
	anchors := map[string]bool{}
	rows, err := p.DB.QueryContext(ctx, `SELECT DISTINCT anchor FROM user_webauthn WHERE user_id = ? AND synced = 1 AND anchor != ''`, uid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return err
		}
		anchors[a] = true
	}
	rows.Close()
	if st := p.Cluster.Status(ctx); st.InCluster && st.Base != "" {
		if a, err := p.currentAnchor(ctx, uid); err == nil && a != "" {
			anchors[a] = true
		}
	}
	for a := range anchors {
		if err := p.Cluster.Purge(ctx, a); err != nil {
			return err
		}
	}
	if len(anchors) > 0 {
		return p.Cluster.Sync(ctx)
	}
	return nil
}

// PurgeAnchor removes every shared passkey of a directory object from the
// cluster: called before a domain account row is given to another
// directory object (decision 558). Not in a cluster that shares passkeys
// (and no copy of one here): nothing to do. An error must stop the
// re-anchoring (fail closed).
func (p *Passkeys) PurgeAnchor(ctx context.Context, anchor string) error {
	if p == nil || p.Cluster == nil || anchor == "" {
		return nil
	}
	st := p.Cluster.Status(ctx)
	var copies int
	if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE anchor = ? AND synced = 1`, anchor).Scan(&copies); err != nil {
		return err
	}
	if (!st.InCluster || st.Base == "") && copies == 0 {
		return nil
	}
	if err := p.Cluster.Purge(ctx, anchor); err != nil {
		return err
	}
	return p.Cluster.Sync(ctx)
}

// recordedAnchors maps each domain account row's recorded anchor to the
// row (an anchor recorded for two rows maps to neither).
func (p *Passkeys) recordedAnchors(ctx context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	if p.Anchor == nil {
		return out, nil
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT id FROM users WHERE source = ?`, SourceDomain)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	dup := map[string]bool{}
	for _, id := range ids {
		a, err := p.Anchor.RecordedAnchor(ctx, id)
		if err != nil {
			return nil, err
		}
		if a == "" {
			continue
		}
		if _, ok := out[a]; ok {
			dup[a] = true
		}
		out[a] = id
	}
	for a := range dup {
		delete(out, a)
	}
	return out, nil
}

// PendingPurges are anchors whose shared passkeys this server removed
// without the cluster (hardyctl reset-2fa): never copied here, and
// purged from the cluster as soon as it can be reached.
func (p *Passkeys) PendingPurges(ctx context.Context) ([]string, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT anchor FROM passkey_sync_pending ORDER BY anchor`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ClearPending forgets a pending purge once it's committed.
func (p *Passkeys) ClearPending(ctx context.Context, anchor string) error {
	_, err := p.DB.ExecContext(ctx, `DELETE FROM passkey_sync_pending WHERE anchor = ?`, anchor)
	return err
}

func timeArg(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return store.FormatTime(*t)
}

// ApplySynced makes this server's copies match view (decision 553): one
// copy per shared passkey whose anchor is the recorded anchor of exactly
// one domain account row here (none recorded: no copy; the account signs
// in with its password once), none for anchors with a pending purge, and
// none at all when this server doesn't take part. A passkey of this
// server's own with the same credential id becomes the copy when it is
// the same account's with the same key; otherwise it is turned off (the
// same id can't honestly be two passkeys). Returns the accounts that lost
// a passkey removed from the cluster (their sessions end).
func (p *Passkeys) ApplySynced(ctx context.Context, view SyncView) ([]GoneCopy, error) {
	anchors, err := p.recordedAnchors(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.PendingPurges(ctx)
	if err != nil {
		return nil, err
	}
	skip := map[string]bool{}
	for _, a := range pending {
		skip[a] = true
	}
	inView := map[string]bool{}
	for _, c := range view.Creds {
		inView[string(c.ID)] = true
	}
	var gone []GoneCopy
	now := store.FormatTime(p.now())
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	// The copies as they are (only ApplySynced adds or changes them, one
	// at a time). Read before the transaction: a database with one
	// connection can't read beside it.
	type copyRow struct {
		id, uid int64
		anchor  string
	}
	have := map[string]copyRow{}
	rows, err := p.DB.QueryContext(ctx, `SELECT id, user_id, credential_id, anchor FROM user_webauthn WHERE synced = 1`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c copyRow
		var cid []byte
		if err := rows.Scan(&c.id, &c.uid, &cid, &c.anchor); err != nil {
			rows.Close()
			return nil, err
		}
		have[string(cid)] = c
	}
	rows.Close()
	if !view.Active && len(have) == 0 {
		return nil, nil
	}
	err = immediateTx(ctx, p.DB, func(q txConn) error {
		keep := map[string]bool{}
		if view.Active {
			for _, c := range view.Creds {
				uid, ok := anchors[c.Anchor]
				if !ok || skip[c.Anchor] {
					continue
				}
				tr := c.Transports
				if tr == nil {
					tr = []string{}
				}
				trJSON, _ := json.Marshal(tr)
				args := []any{uid, c.PublicKey, int64(c.SignCount), c.AAGUID, string(trJSON), c.Format, int64(c.Flags), c.RPID, c.Name,
					c.Passwordless, store.FormatTime(c.Created), timeArg(c.LastUsed), timeArg(c.CloneWarning), c.Anchor, c.Handle}
				if ex, ok := have[string(c.ID)]; ok {
					if _, err := q.ExecContext(ctx, `UPDATE user_webauthn SET user_id = ?, public_key = ?, sign_count = ?, aaguid = ?, transports = ?,
						attestation_format = ?, flags = ?, rp_id = ?, name = ?, passwordless = ?, created_at = ?, last_used_at = ?, clone_warning_at = ?,
						anchor = ?, handle = ? WHERE id = ?`, append(args, ex.id)...); err != nil {
						return err
					}
					keep[string(c.ID)] = true
					continue
				}
				var ownID, ownUID int64
				var ownAnchor string
				var ownPub []byte
				err := q.QueryRowContext(ctx, `SELECT id, user_id, anchor, public_key FROM user_webauthn WHERE credential_id = ?`, c.ID).Scan(&ownID, &ownUID, &ownAnchor, &ownPub)
				switch {
				case err == nil && ownUID == uid && ownAnchor == c.Anchor && bytes.Equal(ownPub, c.PublicKey):
					// This server's own passkey, now shared: it becomes the copy.
					if _, err := q.ExecContext(ctx, `UPDATE user_webauthn SET user_id = ?, public_key = ?, sign_count = ?, aaguid = ?, transports = ?,
						attestation_format = ?, flags = ?, rp_id = ?, name = ?, passwordless = ?, created_at = ?, last_used_at = ?, clone_warning_at = ?,
						anchor = ?, handle = ?, synced = 1 WHERE id = ?`, append(args, ownID)...); err != nil {
						return err
					}
					keep[string(c.ID)] = true
				case err == nil:
					if _, err := q.ExecContext(ctx, `UPDATE user_webauthn SET clone_warning_at = ? WHERE id = ? AND clone_warning_at IS NULL`, now, ownID); err != nil {
						return err
					}
				case errors.Is(err, sql.ErrNoRows):
					if _, err := q.ExecContext(ctx, `INSERT INTO user_webauthn (user_id, public_key, sign_count, aaguid, transports, attestation_format, flags,
						rp_id, name, passwordless, created_at, last_used_at, clone_warning_at, anchor, handle, credential_id, synced)
						VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`, append(args, c.ID)...); err != nil {
						return err
					}
					keep[string(c.ID)] = true
				default:
					return err
				}
			}
		}
		for cid, ex := range have {
			if keep[cid] {
				continue
			}
			if _, err := q.ExecContext(ctx, `DELETE FROM user_webauthn WHERE id = ?`, ex.id); err != nil {
				return err
			}
			if view.Active && !inView[cid] {
				gone = append(gone, GoneCopy{UserID: ex.uid, CredID: []byte(cid), Anchor: ex.anchor})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gone, nil
}

// GoneCopy is a copy ApplySynced removed because its passkey left the
// cluster's state.
type GoneCopy struct {
	UserID int64
	CredID []byte
	Anchor string
}

// MigrationCandidates are this server's own passkeys of domain accounts
// made for base that can be shared (decision 557): the account's
// recorded anchor is the passkey's, no purge is pending for it, and skip
// (what the cluster already has, or an account at its limit) says no.
func (p *Passkeys) MigrationCandidates(ctx context.Context, base string, skip func(id []byte, anchor string) bool) ([]ClusterCred, error) {
	anchors, err := p.recordedAnchors(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.PendingPurges(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE synced = 0 AND rp_id = ? AND anchor != '' ORDER BY id`, base)
	if err != nil {
		return nil, err
	}
	var rs []*pkRow
	for rows.Next() {
		r, err := scanPK(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		rs = append(rs, r)
	}
	rows.Close()
	var out []ClusterCred
	for _, r := range rs {
		if uid, ok := anchors[r.anchor]; !ok || uid != r.userID {
			continue
		}
		if containsString(pending, r.anchor) || (skip != nil && skip(r.credID, r.anchor)) {
			continue
		}
		h := r.handle
		if len(h) == 0 {
			if h, err = p.handle(ctx, r.userID); err != nil {
				return nil, err
			}
		}
		var tr []string
		_ = json.Unmarshal([]byte(r.transports), &tr)
		out = append(out, ClusterCred{ID: r.credID, Anchor: r.anchor, Handle: h, PublicKey: r.pub, SignCount: uint32(r.signCount),
			AAGUID: r.aaguid, Transports: tr, Format: r.format, Flags: uint8(r.flags), RPID: r.rpID, Name: r.name, Passwordless: r.passwordless,
			Created: store.ParseTime(r.created), LastUsed: timePtr(r.lastUsed), CloneWarning: timePtr(r.clone)})
	}
	return out, nil
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Detach turns this server's copies into passkeys of its own when it
// leaves the cluster (decision 557): those made for keepRP (this
// server's own base, which they keep working under) stay, with their
// handles; any others stop counting and go. Returns how many stayed and
// went.
func (p *Passkeys) Detach(ctx context.Context, keepRP string) (kept, dropped int, err error) {
	err = immediateTx(ctx, p.DB, func(q txConn) error {
		if keepRP != "" {
			res, err := q.ExecContext(ctx, `UPDATE user_webauthn SET synced = 0 WHERE synced = 1 AND rp_id = ?`, keepRP)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			kept = int(n)
		}
		res, err := q.ExecContext(ctx, `DELETE FROM user_webauthn WHERE synced = 1`)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		dropped = int(n)
		return nil
	})
	return
}
