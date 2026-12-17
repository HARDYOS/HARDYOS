// Package passkeysync shares domain accounts' passkeys across a cluster
// (decisions 550-559, docs/plans/cluster-passkeys.md). It is hardyd's
// auth.PasskeyCluster: every change to a shared passkey (adding, renaming,
// passwordless on or off, removing, purging an account's, and each use
// with its counter) is an entry of the cluster's replicated state,
// committed before the change or the sign-in counts. It keeps this
// server's copies (auth.Passkeys.ApplySynced) in step with the state,
// registers this server's desktop under the shared base, shares the
// passkeys this server had before (migration), and turns the copies into
// passkeys of its own when the server leaves the cluster.
package passkeysync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
)

// Membership is what the service needs of the cluster (member.Live).
type Membership interface {
	Self() (cluster.Node, error)
	State() cluster.State
	Leader() (cluster.NodeID, bool)
	Quorate() (bool, time.Time)
	Propose(ctx context.Context, t cluster.CommandType, body any, actor cluster.Actor) (uint64, error)
	WaitApplied(ctx context.Context, index uint64) error
	Subscribe(ctx context.Context) <-chan cluster.Event
}

// Limits (decision 559).
const (
	// ChangesPerAnchor passkey changes (add, rename, passwordless, remove)
	// per account in ChangeWindow.
	ChangesPerAnchor = 30
	ChangeWindow     = 10 * time.Minute
	// proposeRate and proposeBurst bound every passkey entry this server
	// proposes (sign-ins too), well under the leader's per-member budget
	// (decision 372), so passkey churn never crowds out HA reports.
	proposeRate  = 5.0
	proposeBurst = 60.0
	// purgeRate and purgeBurst: purges (two-factor resets, re-anchoring,
	// removing all of an account's passkeys) have a budget of their own,
	// so sign-ins can't starve them (decision 559).
	purgeRate  = 1.0
	purgeBurst = 30.0
	// maxLimited bounds the per-account limiter (entries outside the
	// window are pruned first).
	maxLimited = 10000
	// purgeSkew is how much earlier than an anchor's purge a passkey must
	// have been made for the purge to count as evidence against it when a
	// pending removal is dropped (servers' clocks differ; decision 560).
	// It only ever keeps a removal pending longer.
	purgeSkew = 5 * time.Minute
	// commitTimeout bounds a passkey entry: a sign-in doesn't wait longer
	// for the cluster before it falls back.
	commitTimeout = 8 * time.Second
	// resyncEvery re-applies the copies even without a new entry (an
	// account's anchor recorded meanwhile).
	resyncEvery = 10 * time.Second
)

// Service is the cluster side of passkeys.
type Service struct {
	M        Membership
	Passkeys *auth.Passkeys
	// Base is this server's own passkey base and desktop label (the
	// API's passkeyBase).
	Base func(ctx context.Context) (base, desktop string)
	// Audit records what the service does on its own (sharing this
	// server's passkeys, a pending purge done); nil: nothing.
	Audit func(ctx context.Context, action, target, detail string)
	// Gone hears about accounts that lost a passkey removed on another
	// server (their sessions here end).
	Gone func(ctx context.Context, uid int64)
	Log  *slog.Logger
	Now  func() time.Time

	mu      sync.Mutex
	limits  map[string][]time.Time
	tokens  float64
	last    time.Time
	ptokens float64
	plast   time.Time
	refused map[string]time.Time
	// migRefused: passkeys of this server's own the cluster didn't take
	// when proposed (by credential key), not proposed again for a while.
	migRefused map[string]time.Time
	// here: removals this server proposed (their sessions are the
	// request's business, not Gone's).
	here map[string]time.Time

	syncMu   sync.Mutex
	frozen   bool
	leaving  *cluster.PasskeyState
	syncKey  string
	syncedAt time.Time
}

var _ auth.PasskeyCluster = (*Service)(nil)

type actorKey struct{}

// WithActor names who a change is for, in the cluster log's entry.
func WithActor(ctx context.Context, a cluster.Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

func actorOf(ctx context.Context) cluster.Actor {
	if a, ok := ctx.Value(actorKey{}).(cluster.Actor); ok {
		return a
	}
	return cluster.Actor{Kind: "system", Name: "passkeys"}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) snapshot() (*cluster.Snapshot, cluster.NodeID, bool) {
	self, err := s.M.Self()
	st := s.M.State()
	if err != nil || st == nil {
		return nil, "", false
	}
	snap := st.Snapshot()
	if snap == nil || snap.Cluster == "" {
		return nil, "", false
	}
	return snap, self.ID, true
}

func (s *Service) ownBase(ctx context.Context) (string, string) {
	if s.Base == nil {
		return "", ""
	}
	b, d := s.Base(ctx)
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b), ".")), strings.ToLower(d)
}

func taking(snap *cluster.Snapshot, self cluster.NodeID, own, desk string) bool {
	ps := snap.Passkeys
	if ps == nil || ps.Base == "" || own != ps.Base {
		return false
	}
	m := ps.Members[self]
	return m != nil && m.Desktop == desk
}

// Status implements auth.PasskeyCluster.
func (s *Service) Status(ctx context.Context) auth.ClusterPasskeyStatus {
	own, desk := s.ownBase(ctx)
	out := auth.ClusterPasskeyStatus{OwnBase: own}
	snap, self, ok := s.snapshot()
	if !ok {
		return out
	}
	out.InCluster = true
	if snap.Passkeys != nil {
		out.Base = snap.Passkeys.Base
	}
	s.syncMu.Lock()
	frozen := s.frozen
	s.syncMu.Unlock()
	out.Taking = !frozen && taking(snap, self, own, desk)
	return out
}

// Fresh implements auth.PasskeyCluster.
func (s *Service) Fresh() bool {
	q, _ := s.M.Quorate()
	_, ok := s.M.Leader()
	return q && ok
}

// Handle implements auth.PasskeyCluster.
func (s *Service) Handle(anchor string) []byte {
	snap, _, ok := s.snapshot()
	if !ok || snap.Passkeys == nil {
		return nil
	}
	return bytes.Clone(snap.Passkeys.Handles[anchor])
}

func fromState(p *cluster.SyncedPasskey) auth.ClusterCred {
	return auth.ClusterCred{ID: p.ID, Handle: p.Handle, PublicKey: p.PublicKey, AAGUID: p.AAGUID, Anchor: p.Anchor, SignCount: p.SignCount,
		Transports: p.Transports, Format: p.Format, Flags: p.Flags, RPID: p.RPID, Name: p.Name, Passwordless: p.Passwordless,
		Created: p.Created, LastUsed: p.LastUsed, CloneWarning: p.CloneWarning}
}

func toState(c auth.ClusterCred) cluster.SyncedPasskey {
	return cluster.SyncedPasskey{ID: c.ID, Anchor: c.Anchor, Handle: c.Handle, PublicKey: c.PublicKey, SignCount: c.SignCount,
		AAGUID: c.AAGUID, Transports: c.Transports, Format: c.Format, Flags: c.Flags, RPID: c.RPID, Name: c.Name,
		Passwordless: c.Passwordless, Created: c.Created.UTC(), LastUsed: c.LastUsed, CloneWarning: c.CloneWarning}
}

func viewOf(ps *cluster.PasskeyState) auth.SyncView {
	v := auth.SyncView{Active: true, Gone: goneIn(ps)}
	if ps != nil {
		for _, p := range ps.Creds {
			v.Creds = append(v.Creds, fromState(p))
		}
	}
	return v
}

// goneIn is the evidence ps holds that a passkey left the cluster
// (decision 560).
func goneIn(ps *cluster.PasskeyState) func(id []byte, anchor string, created time.Time) bool {
	if ps == nil {
		return nil
	}
	return func(id []byte, anchor string, created time.Time) bool {
		return state.PasskeyGone(ps, id, anchor, created)
	}
}

// Sync implements auth.PasskeyCluster: this server's copies follow the
// state it has applied (none while it doesn't take part).
func (s *Service) Sync(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if s.frozen {
		return nil
	}
	own, desk := s.ownBase(ctx)
	snap, self, ok := s.snapshot()
	// Not taking part, or the state unknown (not in a cluster as far as
	// this server can tell, its log not replayed yet): the copies stay,
	// dormant; only what the state says left goes (decision 560).
	view := auth.SyncView{}
	key := "out"
	if ok {
		view.Gone = goneIn(snap.Passkeys)
		key = fmt.Sprintf("out/%d", snap.Index)
		if taking(snap, self, own, desk) {
			view = viewOf(snap.Passkeys)
			key = fmt.Sprintf("%d/%s/%s", snap.Index, own, desk)
		}
	}
	if key == s.syncKey && s.now().Sub(s.syncedAt) < resyncEvery {
		return nil
	}
	gone, err := s.Passkeys.ApplySynced(ctx, view)
	if err != nil {
		return err
	}
	s.syncKey, s.syncedAt = key, s.now()
	s.ended(ctx, gone)
	return nil
}

// ended tells Gone about the accounts that lost a copy because its passkey
// left the cluster.
func (s *Service) ended(ctx context.Context, gone []auth.GoneCopy) {
	if s.Gone == nil {
		return
	}
	seen := map[int64]bool{}
	for _, g := range gone {
		// A removal made here: the request that made it decides which
		// sessions end (the browser that removed it stays signed in).
		if s.madeHere("cred:"+state.CredKey(g.CredID)) || s.madeHere("anchor:"+g.Anchor) || seen[g.UserID] {
			continue
		}
		seen[g.UserID] = true
		s.Gone(ctx, g.UserID)
	}
}

// markHere notes a removal this server proposes (madeHere).
func (s *Service) markHere(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.here == nil || len(s.here) > 10000 {
		s.here = map[string]time.Time{}
	}
	for _, k := range keys {
		s.here[k] = s.now()
	}
}

func (s *Service) madeHere(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.here[key]
	if ok && s.now().Sub(t) < 2*time.Minute {
		return true
	}
	delete(s.here, key)
	return false
}

// ---- proposing ---------------------------------------------------------------------

var errDown = errors.New("the cluster can't be reached")

// allow takes a token from this server's passkey budget and, for a
// change (anchor != ""), from the account's (decision 559).
func (s *Service) allow(anchor string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.last.IsZero() {
		s.tokens, s.last = proposeBurst, now
	}
	s.tokens = min(proposeBurst, s.tokens+now.Sub(s.last).Seconds()*proposeRate)
	s.last = now
	if s.tokens < 1 {
		return false
	}
	if anchor != "" {
		if s.limits == nil {
			s.limits = map[string][]time.Time{}
		}
		if _, ok := s.limits[anchor]; !ok && len(s.limits) >= maxLimited {
			for a, ts := range s.limits {
				if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= ChangeWindow {
					delete(s.limits, a)
				}
			}
			if len(s.limits) >= maxLimited {
				return false
			}
		}
		var keep []time.Time
		for _, t := range s.limits[anchor] {
			if now.Sub(t) < ChangeWindow {
				keep = append(keep, t)
			}
		}
		if len(keep) >= ChangesPerAnchor {
			s.limits[anchor] = keep
			return false
		}
		s.limits[anchor] = append(keep, now)
	}
	s.tokens--
	return true
}

// allowPurge takes a token from the purges' own budget (decision 559).
func (s *Service) allowPurge() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.plast.IsZero() {
		s.ptokens, s.plast = purgeBurst, now
	}
	s.ptokens = min(purgeBurst, s.ptokens+now.Sub(s.plast).Seconds()*purgeRate)
	s.plast = now
	if s.ptokens < 1 {
		return false
	}
	s.ptokens--
	return true
}

// propose commits an entry and waits until this server applied it. A
// refusal is *cluster.ErrRefused; anything else that kept it from being
// committed is errDown.
func (s *Service) propose(ctx context.Context, t cluster.CommandType, body any) error {
	cctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	idx, err := s.M.Propose(cctx, t, body, actorOf(ctx))
	var re *cluster.ErrRefused
	if errors.As(err, &re) {
		return err
	}
	if err != nil {
		s.log().Warn("passkeys: the cluster didn't take an entry", "type", t, "err", err)
		return fmt.Errorf("%w: %v", errDown, err)
	}
	if err := s.M.WaitApplied(cctx, idx); err != nil {
		return fmt.Errorf("%w: %v", errDown, err)
	}
	return nil
}

func refusal(err error) (string, bool) {
	var re *cluster.ErrRefused
	if errors.As(err, &re) {
		return re.Reason, true
	}
	return "", false
}

// changeErr maps a change's failure to what people see.
func changeErr(err error) error {
	if err == nil {
		return nil
	}
	if why, ok := refusal(err); ok {
		switch {
		case strings.Contains(why, state.ErrLastSharedPasskey.Error()):
			return auth.ErrLastFactor
		case strings.Contains(why, "no such passkey"):
			return auth.ErrPasskeyNotFound
		case strings.Contains(why, "already registered"):
			return fmt.Errorf("%w: this passkey is already registered", auth.ErrPasskeyRejected)
		case strings.Contains(why, "at most"):
			return auth.ErrTooManyPasskeys
		}
		return fmt.Errorf("%w: %s", auth.ErrPasskeyRejected, why)
	}
	return auth.ErrPasskeyClusterDown
}

// Add implements auth.PasskeyCluster.
func (s *Service) Add(ctx context.Context, c auth.ClusterCred) error {
	if !s.allow(c.Anchor) {
		return auth.ErrPasskeyChurn
	}
	return changeErr(s.propose(ctx, cluster.CmdPasskeyAdd, state.PasskeyAddBody{Cred: toState(c)}))
}

// Update implements auth.PasskeyCluster.
func (s *Service) Update(ctx context.Context, id []byte, anchor string, name *string, passwordless *bool) error {
	if !s.allow(anchor) {
		return auth.ErrPasskeyChurn
	}
	return changeErr(s.propose(ctx, cluster.CmdPasskeyUpdate, state.PasskeyUpdateBody{ID: id, Anchor: anchor, Name: name, Passwordless: passwordless}))
}

// Remove implements auth.PasskeyCluster.
func (s *Service) Remove(ctx context.Context, anchor string, ids [][]byte, keepOne bool) error {
	if !s.allow(anchor) {
		return auth.ErrPasskeyChurn
	}
	for _, id := range ids {
		s.markHere("cred:" + state.CredKey(id))
	}
	return changeErr(s.propose(ctx, cluster.CmdPasskeyRemove, state.PasskeyRemoveBody{Anchor: anchor, IDs: ids, KeepOne: keepOne}))
}

// Purge implements auth.PasskeyCluster. Not limited per account: it only
// ever removes, and an administrator's reset or a re-anchoring must not
// be refused for churn.
func (s *Service) Purge(ctx context.Context, anchor string) error {
	if !s.allowPurge() {
		return auth.ErrPasskeyChurn
	}
	s.markHere("anchor:" + anchor)
	return changeErr(s.propose(ctx, cluster.CmdPasskeyPurge, state.PasskeyPurgeBody{Anchor: anchor}))
}

// Used implements auth.PasskeyCluster (decision 555): the use is
// accepted only once its entry is committed and applied here, and the
// passkey is then still there and not turned off.
func (s *Service) Used(ctx context.Context, id []byte, anchor string, count uint32, passwordless bool) error {
	if !s.allow("") {
		return auth.ErrPasskeyStale
	}
	err := s.propose(ctx, cluster.CmdPasskeyUsed, state.PasskeyUsedBody{ID: id, Anchor: anchor, SignCount: count, Passwordless: passwordless})
	if why, ok := refusal(err); ok {
		// Removed, turned off before (another member said so), another
		// anchor, not allowed without the password.
		return fmt.Errorf("%w: %s", auth.ErrPasskeyRejected, why)
	}
	if err != nil {
		return auth.ErrPasskeyStale
	}
	snap, _, ok := s.snapshot()
	if !ok || snap.Passkeys == nil {
		return auth.ErrPasskeyRejected
	}
	p := snap.Passkeys.Creds[state.CredKey(id)]
	switch {
	case p == nil || p.Anchor != anchor:
		return auth.ErrPasskeyRejected
	case p.CloneWarning != nil:
		// Our counter (or a later one) wasn't above the cluster's highest.
		return auth.ErrPasskeyCloned
	}
	return nil
}

// ---- the loop ----------------------------------------------------------------------

// Run keeps the copies, this server's registration and its migration in
// step until ctx ends.
func (s *Service) Run(ctx context.Context) {
	events := s.M.Subscribe(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	s.Tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-events:
			if !ok {
				events = s.M.Subscribe(ctx)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}
			if strings.HasPrefix(string(e.Type), "passkey.") || strings.HasPrefix(string(e.Type), "member.") || e.Type == "" {
				s.Tick(ctx)
			}
		case <-t.C:
			s.Tick(ctx)
		}
	}
}

// Tick does one round: pending purges, this server's registration under
// the shared base, sharing its own passkeys, and the copies.
func (s *Service) Tick(ctx context.Context) {
	s.syncMu.Lock()
	frozen := s.frozen
	s.syncMu.Unlock()
	if frozen {
		return
	}
	snap, self, ok := s.snapshot()
	if ok {
		s.pendingPurges(ctx)
		s.pendingRemovals(ctx)
		s.register(ctx, snap, self)
		if snap2, self2, ok := s.snapshot(); ok {
			s.migrate(ctx, snap2, self2)
		}
	}
	if err := s.Sync(ctx); err != nil {
		s.log().Warn("passkeys: copying the cluster's passkeys", "err", err)
	}
}

func (s *Service) audit(ctx context.Context, action, target, detail string) {
	if s.Audit != nil {
		s.Audit(ctx, action, target, detail)
	}
}

// pendingPurges removes from the cluster what hardyctl reset-2fa removed
// here without it.
func (s *Service) pendingPurges(ctx context.Context) {
	list, err := s.Passkeys.PendingPurges(ctx)
	if err != nil || len(list) == 0 {
		return
	}
	for _, a := range list {
		if state.ValidAnchor(a) != nil {
			_ = s.Passkeys.ClearPending(ctx, a)
			continue
		}
		if err := s.Purge(ctx, a); err != nil {
			return // later
		}
		_ = s.Passkeys.ClearPending(ctx, a)
		s.audit(ctx, "auth.passkey.remove", a, "the passkeys of a two-factor reset made without the cluster were removed from every server")
	}
}

// pendingRemovals removes from the cluster the dormant copies removed
// here while it couldn't be told (decision 560); one the cluster doesn't
// have (any more, or for that account) is done with.
func (s *Service) pendingRemovals(ctx context.Context) {
	list, err := s.Passkeys.PendingRemovals(ctx)
	if err != nil || len(list) == 0 {
		return
	}
	own, desk := s.ownBase(ctx)
	for _, r := range list {
		snap, self, ok := s.snapshot()
		if !ok {
			return
		}
		ps := snap.Passkeys
		var p *cluster.SyncedPasskey
		if ps != nil {
			p = ps.Creds[state.CredKey(r.CredID)]
		}
		// A purge counts against the passkey only if it was made well
		// before (purgeSkew: the creating server's clock may be behind the
		// proposer's); a removal record of this anchor counts as it is.
		created := r.Created
		if !created.IsZero() {
			created = created.Add(purgeSkew)
		}
		if state.PasskeyGone(ps, r.CredID, r.Anchor, created) && (p == nil || p.Anchor != r.Anchor) {
			// The cluster says it left (removed, or the anchor purged):
			// done. Only positive evidence counts: a state restored from an
			// older snapshot may simply not have it yet (decision 560).
			_ = s.Passkeys.ClearRemoval(ctx, r.CredID, r.Anchor)
			continue
		}
		if p == nil || p.Anchor != r.Anchor {
			// Not in this state (not yet, or never), or shared for another
			// account (a credential id proves nothing, 561: not ours to
			// remove). Kept: the passkey stays out of this server; looked
			// at again next time.
			continue
		}
		if !taking(snap, self, own, desk) {
			return // later, once this server takes part again
		}
		err := s.Remove(ctx, r.Anchor, [][]byte{r.CredID}, r.KeepOne)
		if errors.Is(err, auth.ErrLastFactor) {
			_ = s.Passkeys.KeepRemovedHere(ctx, r.CredID, r.Anchor)
			s.audit(ctx, "auth.passkey.remove", r.Anchor, "a passkey removed on this server while it couldn't reach the cluster stays on the other servers: it is the administrator's last working second factor there")
			continue
		}
		if err != nil && !errors.Is(err, auth.ErrPasskeyNotFound) {
			return // later
		}
		_ = s.Passkeys.ClearRemoval(ctx, r.CredID, r.Anchor)
		s.audit(ctx, "auth.passkey.remove", r.Anchor, "a passkey removed on this server while it couldn't reach the cluster was removed from every server")
	}
}

// register makes this server take part when its own base is the shared
// one (its desktop label under it), and stop when it no longer is.
func (s *Service) register(ctx context.Context, snap *cluster.Snapshot, self cluster.NodeID) {
	ps := snap.Passkeys
	if ps == nil || ps.Base == "" {
		return
	}
	own, desk := s.ownBase(ctx)
	m := ps.Members[self]
	var body state.PasskeyMemberBody
	switch {
	case own == ps.Base && desk != "" && (m == nil || m.Desktop != desk):
		body = state.PasskeyMemberBody{Base: ps.Base, Desktop: desk}
	case own != ps.Base && m != nil:
		body = state.PasskeyMemberBody{Base: ps.Base}
	default:
		return
	}
	key := body.Base + "/" + body.Desktop
	s.mu.Lock()
	if s.refused == nil {
		s.refused = map[string]time.Time{}
	}
	if t, ok := s.refused[key]; ok && s.now().Sub(t) < 10*time.Minute {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if !s.allow("") {
		return
	}
	err := s.propose(ctx, cluster.CmdPasskeyMember, body)
	if why, ok := refusal(err); ok {
		s.mu.Lock()
		s.refused[key] = s.now()
		s.mu.Unlock()
		s.log().Warn("passkeys: this server can't take part in shared passkeys", "reason", why)
		return
	}
	if err == nil {
		if body.Desktop != "" {
			s.audit(ctx, "cluster.passkeys.member", body.Desktop+"."+body.Base, "this server shares passkeys with the cluster under "+body.Base)
		} else {
			s.audit(ctx, "cluster.passkeys.member", body.Base, "this server no longer shares passkeys (its base domain isn't "+body.Base+" any more)")
		}
	}
}

// migrate shares this server's own passkeys of domain accounts made for
// the shared base (decision 557), a batch at a time.
func (s *Service) migrate(ctx context.Context, snap *cluster.Snapshot, self cluster.NodeID) {
	own, desk := s.ownBase(ctx)
	if !taking(snap, self, own, desk) {
		return
	}
	ps := snap.Passkeys
	cands, err := s.Passkeys.MigrationCandidates(ctx, ps.Base, func(id []byte, anchor string, created time.Time) bool {
		// Already shared, or removed or purged before (decision 560).
		return ps.Creds[state.CredKey(id)] != nil || state.PasskeyBlocked(ps, id, anchor, created)
	})
	if err != nil || len(cands) == 0 {
		return
	}
	// Only what the applier takes, at most a batch: rejected ones never
	// hold back the valid ones behind them.
	check := state.NewMigrateCheck(ps)
	body := state.PasskeyMigrateBody{}
	for _, c := range cands {
		p := toState(c)
		if s.migrationRefused(state.CredKey(p.ID)) || !check.Accepts(p) {
			continue
		}
		body.Creds = append(body.Creds, p)
		if len(body.Creds) == state.MaxPasskeyBatch {
			break
		}
	}
	if len(body.Creds) == 0 || !s.allow("") {
		return
	}
	err = s.propose(ctx, cluster.CmdPasskeyMigrate, body)
	if _, refused := refusal(err); err != nil && !refused {
		s.log().Warn("passkeys: sharing this server's passkeys", "err", err)
		return
	}
	// Backstop: whatever the cluster didn't take isn't proposed again for
	// a while, so a mismatch between this check and the applier can't
	// loop (each commit wakes Tick).
	taken := 0
	after, _, ok := s.snapshot()
	for _, p := range body.Creds {
		key := state.CredKey(p.ID)
		if err == nil && ok && took(after.Passkeys, p) {
			taken++
			continue
		}
		s.refuseMigration(key)
	}
	if taken < len(body.Creds) {
		s.log().Warn("passkeys: the cluster didn't take some of this server's passkeys", "proposed", len(body.Creds), "taken", taken)
	}
	if taken > 0 {
		s.audit(ctx, "auth.passkey.share", ps.Base, fmt.Sprintf("%d passkeys of domain accounts made on this server now work on every server of the cluster", taken))
	}
}

// took reports whether the state now has this passkey, not just its
// credential id: another server may have shared a colliding id first, which
// the cluster didn't take from here (so it isn't counted or audited).
func took(ps *cluster.PasskeyState, p cluster.SyncedPasskey) bool {
	if ps == nil {
		return false
	}
	c := ps.Creds[state.CredKey(p.ID)]
	return c != nil && c.Anchor == p.Anchor && bytes.Equal(c.PublicKey, p.PublicKey)
}

// migrationRetry is how long a passkey the cluster didn't take isn't
// proposed again.
const migrationRetry = time.Hour

func (s *Service) migrationRefused(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.migRefused[key]
	return ok && s.now().Sub(t) < migrationRetry
}

func (s *Service) refuseMigration(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.migRefused == nil {
		s.migRefused = map[string]time.Time{}
	}
	if len(s.migRefused) >= maxLimited {
		for k, t := range s.migRefused {
			if s.now().Sub(t) >= migrationRetry {
				delete(s.migRefused, k)
			}
		}
		// Still full of live entries: the oldest makes room, so the newest
		// refusal is always recorded (it is the one that would loop now).
		for len(s.migRefused) >= maxLimited {
			oldest, ot := "", time.Time{}
			for k, t := range s.migRefused {
				if oldest == "" || t.Before(ot) || t.Equal(ot) && k < oldest {
					oldest, ot = k, t
				}
			}
			delete(s.migRefused, oldest)
		}
	}
	s.migRefused[key] = s.now()
}

// ---- leaving -----------------------------------------------------------------------

// PrepareLeave stops following the state while the server leaves (or
// dissolves) the cluster, keeping what the state shares for Left.
func (s *Service) PrepareLeave(ctx context.Context) {
	_ = s.Sync(ctx)
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.frozen = true
	s.leaving = nil
	if snap, _, ok := s.snapshot(); ok && snap.Passkeys != nil {
		ps := *snap.Passkeys
		s.leaving = &ps
	}
}

// Left finishes a leave (left) or gives it up: the copies made for this
// server's own base become its own passkeys (they keep working here
// alone, with the last state the cluster had); any others stop counting
// (decision 557).
func (s *Service) Left(ctx context.Context, left bool) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	defer func() { s.frozen, s.leaving, s.syncKey = false, nil, "" }()
	if !left {
		return
	}
	own, _ := s.ownBase(ctx)
	ps := s.leaving
	if st := s.M.State(); st != nil {
		if snap := st.Snapshot(); snap != nil && snap.Cluster != "" && snap.Passkeys != nil {
			ps = snap.Passkeys // the state as of this server's removal
		}
	}
	if ps != nil && ps.Base == own && own != "" {
		gone, err := s.Passkeys.ApplySynced(ctx, viewOf(ps))
		if err != nil {
			s.log().Warn("passkeys: last copy before leaving", "err", err)
		}
		s.ended(ctx, gone)
	}
	kept, dropped, err := s.Passkeys.Detach(ctx, own)
	if err != nil {
		s.log().Error("passkeys: keeping the shared passkeys after leaving", "err", err)
		return
	}
	if kept+dropped > 0 {
		s.audit(ctx, "auth.passkey.unshare", own, fmt.Sprintf("left the cluster: %d shared passkeys kept as this server's own; %d made for another base kept as a second factor that no longer signs in", kept, dropped))
	}
}
