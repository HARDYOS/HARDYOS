package auth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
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
	if p.Cluster == nil || row.dormant {
		return nil, ErrPasskeyStale
	}
	if p.Actor != nil {
		ctx = p.Actor(ctx, uid)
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
	if MustKeepFactor(ctx, p.DB, u) {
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
	st := p.Cluster.Status(ctx)
	if st.InCluster && st.Base != "" {
		if a, err := p.currentAnchor(ctx, uid); err == nil && a != "" {
			anchors[a] = true
		}
	}
	if !st.InCluster && len(anchors) > 0 {
		// Copies of a cluster this server can't see (removed from it, or
		// its state not read yet): purged once it can be, never copied
		// here again (as hardyctl reset-2fa does).
		now := store.FormatTime(p.now())
		for a := range anchors {
			if _, err := p.DB.ExecContext(ctx, `INSERT OR IGNORE INTO passkey_sync_pending (anchor, created_at) VALUES (?, ?)`, a, now); err != nil {
				return err
			}
		}
		return nil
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
	if !st.InCluster {
		// Copies of a cluster this server can't see (removed from it, or
		// its state not read yet): the caller records a pending purge in
		// the same transaction that re-anchors the row and drops them, so
		// they never come back here and leave the cluster once it can be
		// reached (decision 560). Refusing would block the name's new
		// owner here for good.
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

// ApplySynced makes this server's copies match view (decisions 553,
// 560): one copy per shared passkey whose anchor is the recorded anchor
// of exactly one domain account row here, none for anchors with a
// pending purge or passkeys removed here while the cluster couldn't be
// told. A copy goes only on positive evidence: the cluster says it was
// removed (or its anchor purged after it was made), or this server
// removed it. Any other copy it can't confirm now (not taking part, the
// anchor not mapped, missing from the state without a record) stays,
// dormant: it never signs in but still counts as the account's second
// factor. A passkey of this server's own with the same credential id
// becomes the copy when it is the same account's with the same key;
// otherwise the shared one isn't copied and the own one is left alone
// (decision 561). Returns the accounts that lost a copy because its
// passkey left the cluster (their sessions end, as for a removal here),
// and the shared passkeys refused for a clashing credential id.
func (p *Passkeys) ApplySynced(ctx context.Context, view SyncView) ([]GoneCopy, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	var gone []GoneCopy
	var clashes []GoneCopy
	// The recorded anchors come from the sign-in provider on connections
	// of its own (read before the transaction: a database with one
	// connection can't read beside it). A re-anchoring meanwhile leaves a
	// pending purge for the predecessor's anchor, read below under the
	// write lock, so its passkeys never land on the new owner's row; an
	// anchor recorded meanwhile is mapped next time.
	anchors, err := p.recordedAnchors(ctx)
	if err != nil {
		return nil, err
	}
	err = immediateTx(ctx, p.DB, func(q txConn) error {
		gone, clashes = nil, nil
		// Read under the write lock: nothing changes them meanwhile.
		skip, err := queryStrings(ctx, q, `SELECT anchor FROM passkey_sync_pending`)
		if err != nil {
			return err
		}
		// Removed here: by credential id and anchor (a colliding id of
		// another account isn't held back, 561).
		removedHere := map[string]bool{}
		rrows, err := q.QueryContext(ctx, `SELECT credential_id, anchor FROM passkey_sync_removed`)
		if err != nil {
			return err
		}
		for rrows.Next() {
			var id []byte
			var a string
			if err := rrows.Scan(&id, &a); err != nil {
				rrows.Close()
				return err
			}
			removedHere[string(id)+"\x00"+a] = true
		}
		rrows.Close()
		if err := rrows.Err(); err != nil {
			return err
		}
		type copyRow struct {
			id, uid int64
			anchor  string
			created string
			dormant bool
		}
		have := map[string]copyRow{}
		rows, err := q.QueryContext(ctx, `SELECT id, user_id, credential_id, anchor, created_at, dormant FROM user_webauthn WHERE synced = 1`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c copyRow
			var cid []byte
			if err := rows.Scan(&c.id, &c.uid, &cid, &c.anchor, &c.created, &c.dormant); err != nil {
				rows.Close()
				return err
			}
			have[string(cid)] = c
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		keep := map[string]bool{}
		if view.Active {
			for _, c := range view.Creds {
				if skip[c.Anchor] || removedHere[string(c.ID)+"\x00"+c.Anchor] {
					continue
				}
				uid, ok := anchors[c.Anchor]
				if !ok {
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
						anchor = ?, handle = ?, dormant = 0 WHERE id = ?`, append(args, ex.id)...); err != nil {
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
						anchor = ?, handle = ?, synced = 1, dormant = 0, detached_at = NULL WHERE id = ?`, append(args, ownID)...); err != nil {
						return err
					}
					keep[string(c.ID)] = true
				case err == nil:
					// Someone else's passkey here has this credential id: a
					// credential id proves nothing, so the shared one isn't
					// copied and the own one stays as it is (decision 561).
					clashes = append(clashes, GoneCopy{UserID: ownUID, CredID: bytes.Clone(c.ID), Anchor: c.Anchor})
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
			local := skip[ex.anchor] || removedHere[cid+"\x00"+ex.anchor]
			left := view.Gone != nil && view.Gone([]byte(cid), ex.anchor, store.ParseTime(ex.created))
			if !local && !left {
				// Can't tell: kept, dormant (decision 560).
				if !ex.dormant {
					if _, err := q.ExecContext(ctx, `UPDATE user_webauthn SET dormant = 1 WHERE id = ?`, ex.id); err != nil {
						return err
					}
				}
				continue
			}
			if _, err := q.ExecContext(ctx, `DELETE FROM user_webauthn WHERE id = ?`, ex.id); err != nil {
				return err
			}
			if !local {
				gone = append(gone, GoneCopy{UserID: ex.uid, CredID: []byte(cid), Anchor: ex.anchor})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, c := range clashes {
		// Once per credential id (ApplySynced runs every few seconds).
		k := string(c.CredID)
		if p.clashSeen == nil {
			p.clashSeen = map[string]bool{}
		}
		if p.clashSeen[k] || len(p.clashSeen) > 10000 {
			continue
		}
		p.clashSeen[k] = true
		if p.Notify != nil {
			p.Notify(context.WithoutCancel(ctx), PasskeyEvent{UserID: c.UserID, Kind: "shared_clash",
				Passkey: base64.RawURLEncoding.EncodeToString(c.CredID)})
		}
	}
	return gone, nil
}

// queryStrings is the set of a one-column query's values.
func queryStrings(ctx context.Context, q txConn, query string, args ...any) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v []byte
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[string(v)] = true
	}
	return out, rows.Err()
}

// PendingRemoval is a dormant copy removed here while the cluster
// couldn't be told (decision 560).
type PendingRemoval struct {
	CredID  []byte
	Anchor  string
	KeepOne bool
	// Created is when the passkey was made (zero: unknown).
	Created time.Time
}

// PendingRemovals lists those still to tell the cluster.
func (p *Passkeys) PendingRemovals(ctx context.Context) ([]PendingRemoval, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT credential_id, anchor, keep_one, passkey_created FROM passkey_sync_removed WHERE done = 0 ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingRemoval
	for rows.Next() {
		var r PendingRemoval
		var created string
		if err := rows.Scan(&r.CredID, &r.Anchor, &r.KeepOne, &created); err != nil {
			return nil, err
		}
		r.Created = store.ParseTime(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClearRemoval forgets one (the credential id for that anchor) once the
// cluster no longer has the passkey.
func (p *Passkeys) ClearRemoval(ctx context.Context, credID []byte, anchor string) error {
	_, err := p.DB.ExecContext(ctx, `DELETE FROM passkey_sync_removed WHERE credential_id = ? AND anchor = ?`, credID, anchor)
	return err
}

// KeepRemovedHere stops telling the cluster about one it refused (the
// administrator's last shared passkey, decision 556): it stays removed
// here only and is never copied here again.
func (p *Passkeys) KeepRemovedHere(ctx context.Context, credID []byte, anchor string) error {
	_, err := p.DB.ExecContext(ctx, `UPDATE passkey_sync_removed SET done = 1 WHERE credential_id = ? AND anchor = ?`, credID, anchor)
	return err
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
// recorded anchor is the passkey's, no purge is pending for it, it isn't
// a copy kept when this server left a cluster (decision 560), and skip
// (what the cluster already has, removed or purged, or an account at its
// limit) says no.
func (p *Passkeys) MigrationCandidates(ctx context.Context, base string, skip func(id []byte, anchor string, created time.Time) bool) ([]ClusterCred, error) {
	anchors, err := p.recordedAnchors(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.PendingPurges(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE synced = 0 AND rp_id = ? AND anchor != '' AND detached_at IS NULL ORDER BY id`, base)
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
		if containsString(pending, r.anchor) || (skip != nil && skip(r.credID, r.anchor, store.ParseTime(r.created))) {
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
// leaves the cluster (decisions 557, 560): those made for keepRP (this
// server's own base) that the last view confirmed keep working here; one
// still dormant stays dormant; the others, like any passkey made
// for an old base, no longer sign in but still count as the account's
// second factor. None is deleted, and none is shared again on its own
// (detached_at). Returns how many keep working and how many don't.
func (p *Passkeys) Detach(ctx context.Context, keepRP string) (kept, dropped int, err error) {
	err = immediateTx(ctx, p.DB, func(q txConn) error {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE synced = 1 AND dormant = 0 AND rp_id = ? AND ? != ''`, keepRP, keepRP).Scan(&kept); err != nil {
			return err
		}
		var all int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE synced = 1`).Scan(&all); err != nil {
			return err
		}
		dropped = all - kept
		// A copy still dormant after the last view (not in the cluster's
		// final state, or for an anchor not mapped here) stays so: it
		// counts, it doesn't sign in.
		_, err := q.ExecContext(ctx, `UPDATE user_webauthn SET synced = 0, detached_at = ? WHERE synced = 1`, store.FormatTime(p.now()))
		return err
	})
	return
}
