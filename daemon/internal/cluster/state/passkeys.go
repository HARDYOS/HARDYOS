package state

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/hardyos/hardyos/daemon/internal/cluster"
)

// Shared passkeys (decisions 550-559, docs/plans/cluster-passkeys.md):
// domain accounts' passkeys every member that takes part shares under one
// base domain. The state holds only public data. Every entry is checked
// here, on every node alike: a malformed one is refused, never a crash.

func init() { register(passkeysApplier{}) }

// Limits of the shared passkey state.
const (
	// MaxPasskeysPerAnchor matches auth.MaxPasskeys.
	MaxPasskeysPerAnchor = 20
	// MaxSharedPasskeys in the whole cluster.
	MaxSharedPasskeys = 1000
	// MaxPasskeyBatch is how many passkeys one passkey.migrate or
	// passkey.remove carries.
	MaxPasskeyBatch = 20
	maxCredID       = 1023 // WebAuthn's limit
	minCredID       = 16
	maxPublicKey    = 2048
	maxHandle       = 64
	maxPasskeyName  = 64
	maxTransports   = 8
	maxFormat       = 32
	// MaxPasskeyTombstones bounds Removed and Purged each (decision 560).
	MaxPasskeyTombstones = 5000
)

// PasskeyBaseBody is passkey.base's body: the shared base ("" turns
// sharing off). Setting or changing it removes every shared passkey.
// From is the base the administrator saw (refused when it isn't the
// current one: a lagging server, or two changes at once); Confirm must
// be the current base when shared passkeys would go (decision 562).
type PasskeyBaseBody struct {
	Base    string `json:"base"`
	From    string `json:"from"`
	Confirm string `json:"confirm,omitempty"`
}

// Refusals of passkey.base (the API answers 409 for them).
var (
	ErrPasskeyBaseMoved   = errors.New("the shared passkey base changed meanwhile")
	ErrPasskeyBaseConfirm = errors.New("type the current base to confirm: every shared passkey stops working")
)

// PasskeyMemberBody is passkey.member's body: the proposer takes part
// under Base with its desktop label, or stops (Desktop "").
type PasskeyMemberBody struct {
	Base    string `json:"base"`
	Desktop string `json:"desktop"`
}

// PasskeyAddBody is passkey.add's body.
type PasskeyAddBody struct {
	Cred cluster.SyncedPasskey `json:"cred"`
}

// PasskeyMigrateBody is passkey.migrate's body: a member's existing
// passkeys of domain accounts under the shared base.
type PasskeyMigrateBody struct {
	Creds []cluster.SyncedPasskey `json:"creds"`
}

// PasskeyUpdateBody is passkey.update's body.
type PasskeyUpdateBody struct {
	ID           []byte  `json:"id"`
	Anchor       string  `json:"anchor"`
	Name         *string `json:"name,omitempty"`
	Passwordless *bool   `json:"passwordless,omitempty"`
}

// PasskeyRemoveBody is passkey.remove's body. KeepOne refuses the removal
// when it would leave the account without a usable shared passkey (an
// administrator without another factor on the proposing member).
type PasskeyRemoveBody struct {
	Anchor  string   `json:"anchor"`
	IDs     [][]byte `json:"ids"`
	KeepOne bool     `json:"keepOne,omitempty"`
}

// PasskeyPurgeBody is passkey.purge's body: every passkey of a directory
// object goes (the name was given to someone else, a two-factor reset).
type PasskeyPurgeBody struct {
	Anchor string `json:"anchor"`
}

// PasskeyUsedBody is passkey.used's body: a member verified an assertion
// and asks to accept it. Applied only to a passkey that still exists for
// that anchor, works (not clone-warned) and, for a sign-in without the
// password, still may. A counter that doesn't go above the cluster's
// highest marks a clone warning instead (decision 555).
type PasskeyUsedBody struct {
	ID           []byte `json:"id"`
	Anchor       string `json:"anchor"`
	SignCount    uint32 `json:"signCount"`
	Passwordless bool   `json:"passwordless,omitempty"`
}

// ErrLastSharedPasskey is passkey.remove's refusal with KeepOne.
var ErrLastSharedPasskey = errors.New("this is the account's last working passkey and it has no other second factor")

type passkeysApplier struct{}

func (passkeysApplier) Types() []cluster.CommandType {
	return []cluster.CommandType{cluster.CmdPasskeyBase, cluster.CmdPasskeyMember, cluster.CmdPasskeyAdd, cluster.CmdPasskeyMigrate,
		cluster.CmdPasskeyUpdate, cluster.CmdPasskeyRemove, cluster.CmdPasskeyPurge, cluster.CmdPasskeyUsed}
}

func (passkeysApplier) Signers(cluster.CommandType) []cluster.Role { return hardy }

func (passkeysApplier) Apply(s *cluster.Snapshot, c cluster.Command) error {
	switch c.Type {
	case cluster.CmdPasskeyBase:
		return applyPasskeyBase(s, c)
	case cluster.CmdPasskeyMember:
		return applyPasskeyMember(s, c)
	case cluster.CmdPasskeyAdd:
		return applyPasskeyAdd(s, c)
	case cluster.CmdPasskeyMigrate:
		return applyPasskeyMigrate(s, c)
	case cluster.CmdPasskeyUpdate:
		return applyPasskeyUpdate(s, c)
	case cluster.CmdPasskeyRemove:
		return applyPasskeyRemove(s, c)
	case cluster.CmdPasskeyPurge:
		return applyPasskeyPurge(s, c)
	case cluster.CmdPasskeyUsed:
		return applyPasskeyUsed(s, c)
	}
	return fmt.Errorf("%s isn't a passkey command", c.Type)
}

// ---- validation ------------------------------------------------------------------

var (
	labelRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	guidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sidRE    = regexp.MustCompile(`^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$`)
	formatRE = regexp.MustCompile(`^[a-z0-9.-]{0,32}$`)
	transRE  = regexp.MustCompile(`^[a-z-]{1,32}$`)
)

// ValidPasskeyBase checks a shared base: a lower-case DNS name of at
// least two labels, at most 253 characters.
func ValidPasskeyBase(b string) error {
	if len(b) > 253 || b != strings.ToLower(b) || strings.Count(b, ".") < 1 {
		return fmt.Errorf("%q isn't a base domain like home.example.net", b)
	}
	for _, l := range strings.Split(b, ".") {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("%q isn't a base domain like home.example.net", b)
		}
	}
	return nil
}

// ValidAnchor checks a directory anchor: an objectGUID (lower case) or a
// SID (decision 541's AccountAnchor).
func ValidAnchor(a string) error {
	if guidRE.MatchString(a) || sidRE.MatchString(a) {
		return nil
	}
	return errors.New("invalid directory anchor")
}

func validPasskeyName(n string) error {
	if n == "" || n != strings.TrimSpace(n) || !utf8.ValidString(n) || utf8.RuneCountInString(n) > maxPasskeyName {
		return errors.New("a passkey's name has 1-64 characters")
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return errors.New("a passkey's name has no control characters")
		}
	}
	return nil
}

// CredKey is a credential id as the state's map key.
func CredKey(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func validCredID(id []byte) error {
	if len(id) < minCredID || len(id) > maxCredID {
		return errors.New("invalid credential id")
	}
	return nil
}

// validCred checks everything a member says about a passkey.
func validCred(p *cluster.SyncedPasskey, base string) error {
	if err := validCredID(p.ID); err != nil {
		return err
	}
	if err := ValidAnchor(p.Anchor); err != nil {
		return err
	}
	if len(p.Handle) == 0 || len(p.Handle) > maxHandle {
		return errors.New("invalid user handle")
	}
	if len(p.PublicKey) == 0 || len(p.PublicKey) > maxPublicKey {
		return errors.New("invalid public key")
	}
	if _, err := webauthncose.ParsePublicKey(p.PublicKey); err != nil {
		return errors.New("the public key can't be read")
	}
	if len(p.AAGUID) != 0 && len(p.AAGUID) != 16 {
		return errors.New("invalid AAGUID")
	}
	if len(p.Transports) > maxTransports {
		return errors.New("too many transports")
	}
	for _, t := range p.Transports {
		if !transRE.MatchString(t) {
			return errors.New("invalid transport")
		}
	}
	if len(p.Format) > maxFormat || !formatRE.MatchString(p.Format) {
		return errors.New("invalid attestation format")
	}
	if p.RPID != base {
		return fmt.Errorf("the passkey is for %q, not the shared base %q", p.RPID, base)
	}
	if err := validPasskeyName(p.Name); err != nil {
		return err
	}
	if p.Passwordless && !uvFlag(p.Flags) {
		return errors.New("a passkey that didn't verify the person can't sign in without the password")
	}
	if p.CloneWarningVia != "" {
		if err := ValidNodeID(p.CloneWarningVia); err != nil {
			return err
		}
	}
	return nil
}

// uvFlag: the authenticator verified the person at registration.
func uvFlag(f uint8) bool { return f&0x04 != 0 }

// sharing is the passkey state when proposer takes part in it.
func sharing(s *cluster.Snapshot, proposer cluster.NodeID) (*cluster.PasskeyState, error) {
	ps := s.Passkeys
	if ps == nil || ps.Base == "" {
		return nil, errors.New("passkeys aren't shared in this cluster")
	}
	if ps.Members[proposer] == nil {
		return nil, fmt.Errorf("%s doesn't take part in shared passkeys", proposer)
	}
	return ps, nil
}

func anchorCount(ps *cluster.PasskeyState, anchor string) int {
	n := 0
	for _, p := range ps.Creds {
		if p.Anchor == anchor {
			n++
		}
	}
	return n
}

// ---- appliers --------------------------------------------------------------------

func applyPasskeyBase(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyBaseBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	if !activeHardy(s.Nodes[c.Proposer]) {
		return errors.New("only an active server can change the shared passkey base")
	}
	cur := ""
	if s.Passkeys != nil {
		cur = s.Passkeys.Base
	}
	if b.From != cur {
		return fmt.Errorf("%w: it is %q now, not %q", ErrPasskeyBaseMoved, cur, b.From)
	}
	if b.Base == cur {
		return fmt.Errorf("the shared passkey base is %q already", cur)
	}
	if s.Passkeys != nil && len(s.Passkeys.Creds) > 0 && b.Confirm != cur {
		return fmt.Errorf("%w (%d shared passkeys under %s)", ErrPasskeyBaseConfirm, len(s.Passkeys.Creds), cur)
	}
	if b.Base != "" {
		if err := ValidPasskeyBase(b.Base); err != nil {
			return err
		}
	}
	// Passkeys made for the old base don't work under the new one: the
	// state starts over (members take part again, then share theirs).
	// What was removed or purged stays so (decision 560).
	next := &cluster.PasskeyState{Base: b.Base}
	if s.Passkeys != nil {
		next.Removed, next.Purged = s.Passkeys.Removed, s.Passkeys.Purged
	}
	if next.Base == "" && len(next.Removed) == 0 && len(next.Purged) == 0 {
		next = nil
	}
	s.Passkeys = next
	return nil
}

// tombstone records key in m at t, forgetting the oldest beyond the limit
// (by time, then key: the same on every node).
func tombstone(m map[string]time.Time, key string, t time.Time) map[string]time.Time {
	if m == nil {
		m = map[string]time.Time{}
	}
	m[key] = t
	for len(m) > MaxPasskeyTombstones {
		var oldK string
		var oldT time.Time
		first := true
		for k, v := range m {
			if first || v.Before(oldT) || (v.Equal(oldT) && k < oldK) {
				oldK, oldT, first = k, v, false
			}
		}
		delete(m, oldK)
	}
	return m
}

// tombstoneRemoved records a removed credential id of anchor at t. Past
// the limit it forgets from the anchor with the most entries (ties: the
// smaller anchor), its oldest first (by time, then key): the same on every
// node, and one account's add/remove churn only evicts its own records.
func tombstoneRemoved(m map[string]cluster.PasskeyTombstone, key, anchor string, t time.Time) map[string]cluster.PasskeyTombstone {
	if m == nil {
		m = map[string]cluster.PasskeyTombstone{}
	}
	m[key] = cluster.PasskeyTombstone{At: t, Anchor: anchor}
	for len(m) > MaxPasskeyTombstones {
		// The record just made is never the one forgotten.
		count := map[string]int{}
		for k, v := range m {
			if k != key {
				count[v.Anchor]++
			}
		}
		top, n := "", -1
		for a, c := range count {
			if c > n || (c == n && a < top) {
				top, n = a, c
			}
		}
		var oldK string
		var oldT time.Time
		first := true
		for k, v := range m {
			if v.Anchor != top || k == key {
				continue
			}
			if first || v.At.Before(oldT) || (v.At.Equal(oldT) && k < oldK) {
				oldK, oldT, first = k, v.At, false
			}
		}
		delete(m, oldK)
	}
	return m
}

// PasskeyGone reports whether the passkey id of anchor, made at created
// (zero: unknown), was removed from ps or its anchor purged after it was
// made (decision 560): positive evidence that it left the cluster.
//
// As evidence it is strict: a removal counts only if it was this anchor's
// passkey, and a purge only if the passkey's creation time is known and
// not after it (zero: no evidence). A purge from before the passkey was
// made, or a credential id removed for another account, says nothing
// about this one.
func PasskeyGone(ps *cluster.PasskeyState, id []byte, anchor string, created time.Time) bool {
	if ps == nil {
		return false
	}
	if r, ok := ps.Removed[CredKey(id)]; ok && r.Anchor != "" && r.Anchor == anchor {
		return true
	}
	t, ok := ps.Purged[anchor]
	return ok && !created.IsZero() && !created.After(t)
}

// PasskeyBlocked reports whether passkey.migrate would skip the passkey
// (the cautious reading the applier uses: its id removed for any account,
// or its anchor purged after it was made or at an unknown time). A server
// must not propose what the applier would refuse: the commit would wake
// it to propose it again, forever (decision 560).
func PasskeyBlocked(ps *cluster.PasskeyState, id []byte, anchor string, created time.Time) bool {
	if ps == nil {
		return false
	}
	return gonePasskey(ps, &cluster.SyncedPasskey{ID: id, Anchor: anchor, Created: created})
}

// gonePasskey reports whether p was removed (for any account) or its
// anchor purged (after it was made, or it says nothing about when): for
// sharing, the cautious reading: it must not come back.
func gonePasskey(ps *cluster.PasskeyState, p *cluster.SyncedPasskey) bool {
	if _, ok := ps.Removed[CredKey(p.ID)]; ok {
		return true
	}
	t, ok := ps.Purged[p.Anchor]
	return ok && (p.Created.IsZero() || !p.Created.After(t))
}

func applyPasskeyMember(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyMemberBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps := s.Passkeys
	if ps == nil || ps.Base == "" {
		return errors.New("passkeys aren't shared in this cluster")
	}
	if b.Base != ps.Base {
		return fmt.Errorf("the shared base is %q, not %q", ps.Base, b.Base)
	}
	if b.Desktop == "" {
		delete(ps.Members, c.Proposer)
		return nil
	}
	if !labelRE.MatchString(b.Desktop) {
		return errors.New("invalid desktop name")
	}
	if b.Desktop == "sso" {
		return errors.New("sso is the sign-in provider's name")
	}
	for id, m := range ps.Members {
		if id != c.Proposer && m.Desktop == b.Desktop {
			return fmt.Errorf("%s already serves %s.%s: give each server's desktop its own name", id, b.Desktop, ps.Base)
		}
	}
	if ps.Members == nil {
		ps.Members = map[cluster.NodeID]*cluster.PasskeyMember{}
	}
	if m := ps.Members[c.Proposer]; m != nil && m.Desktop == b.Desktop {
		return fmt.Errorf("%s takes part already", c.Proposer)
	}
	ps.Members[c.Proposer] = &cluster.PasskeyMember{Desktop: b.Desktop, Since: c.Time}
	return nil
}

func applyPasskeyAdd(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyAddBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps, err := sharing(s, c.Proposer)
	if err != nil {
		return err
	}
	p := b.Cred
	if err := validCred(&p, ps.Base); err != nil {
		return err
	}
	if p.CloneWarning != nil || p.LastUsed != nil {
		return errors.New("a new passkey has no use or clone warning yet")
	}
	key := CredKey(p.ID)
	if ps.Creds[key] != nil {
		return errors.New("this passkey is already registered")
	}
	if _, ok := ps.Removed[key]; ok {
		return errors.New("this passkey was removed from the cluster")
	}
	if anchorCount(ps, p.Anchor) >= MaxPasskeysPerAnchor {
		return fmt.Errorf("an account can have at most %d passkeys; remove one first", MaxPasskeysPerAnchor)
	}
	if len(ps.Creds) >= MaxSharedPasskeys {
		return fmt.Errorf("the cluster holds at most %d shared passkeys", MaxSharedPasskeys)
	}
	p.Created, p.AddedVia = c.Time, c.Proposer
	p.LastUsedVia, p.CloneWarningVia = "", ""
	putCred(ps, &p)
	return nil
}

func putCred(ps *cluster.PasskeyState, p *cluster.SyncedPasskey) {
	if ps.Creds == nil {
		ps.Creds = map[string]*cluster.SyncedPasskey{}
	}
	if ps.Handles == nil {
		ps.Handles = map[string][]byte{}
	}
	ps.Creds[CredKey(p.ID)] = p
	if ps.Handles[p.Anchor] == nil {
		ps.Handles[p.Anchor] = bytes.Clone(p.Handle)
	}
}

// applyPasskeyMigrate shares a member's existing passkeys. Each is taken
// on its own: an invalid one, one over the limits, or one removed or
// purged before (decision 560) is skipped. One already shared with the
// same anchor and key is merged (the higher counter, the earlier clone
// warning); one with the same credential id but another anchor or key is
// skipped and the shared one left alone: a credential id is no proof of
// anything, so it can't turn someone else's passkey off (decision 561).
func applyPasskeyMigrate(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyMigrateBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps, err := sharing(s, c.Proposer)
	if err != nil {
		return err
	}
	if len(b.Creds) == 0 || len(b.Creds) > MaxPasskeyBatch {
		return fmt.Errorf("passkey.migrate carries 1-%d passkeys", MaxPasskeyBatch)
	}
	for i := range b.Creds {
		p := b.Creds[i]
		if validCred(&p, ps.Base) != nil {
			continue
		}
		if p.LastUsedVia != "" && ValidNodeID(p.LastUsedVia) != nil {
			continue
		}
		if gonePasskey(ps, &p) {
			continue
		}
		key := CredKey(p.ID)
		if cur := ps.Creds[key]; cur != nil {
			if cur.Anchor != p.Anchor || !bytes.Equal(cur.PublicKey, p.PublicKey) {
				continue
			}
			if p.SignCount > cur.SignCount {
				cur.SignCount = p.SignCount
			}
			if p.CloneWarning != nil && (cur.CloneWarning == nil || p.CloneWarning.Before(*cur.CloneWarning)) {
				t := *p.CloneWarning
				cur.CloneWarning, cur.CloneWarningVia = &t, c.Proposer
			}
			continue
		}
		if anchorCount(ps, p.Anchor) >= MaxPasskeysPerAnchor || len(ps.Creds) >= MaxSharedPasskeys {
			continue
		}
		if p.Created.IsZero() {
			p.Created = c.Time
		}
		p.AddedVia = c.Proposer
		if p.CloneWarning != nil {
			p.CloneWarningVia = c.Proposer
		}
		putCred(ps, &p)
	}
	return nil
}

// MigrateCheck says, for a batch a server is about to propose, which
// passkeys applyPasskeyMigrate would take as new: the same checks in the
// same order (a valid passkey for the shared base, not removed or purged
// before, not shared already, the account's and the cluster's limits),
// counting what the batch has taken so far. A server proposes only those:
// an entry the applier would skip still commits and wakes the server to
// propose it again (decision 560).
type MigrateCheck struct {
	ps        *cluster.PasskeyState
	perAnchor map[string]int
	total     int
	seen      map[string]bool
}

// NewMigrateCheck starts a batch against ps (nil: nothing is taken).
func NewMigrateCheck(ps *cluster.PasskeyState) *MigrateCheck {
	m := &MigrateCheck{ps: ps, perAnchor: map[string]int{}, seen: map[string]bool{}}
	if ps != nil {
		m.total = len(ps.Creds)
		for _, p := range ps.Creds {
			m.perAnchor[p.Anchor]++
		}
	}
	return m
}

// Accepts reports whether p would be taken as a new shared passkey after
// the ones accepted before it in this batch, and counts it if so.
func (m *MigrateCheck) Accepts(p cluster.SyncedPasskey) bool {
	ps := m.ps
	if ps == nil || ps.Base == "" {
		return false
	}
	if validCred(&p, ps.Base) != nil || (p.LastUsedVia != "" && ValidNodeID(p.LastUsedVia) != nil) || gonePasskey(ps, &p) {
		return false
	}
	key := CredKey(p.ID)
	if ps.Creds[key] != nil || m.seen[key] {
		return false
	}
	if m.perAnchor[p.Anchor] >= MaxPasskeysPerAnchor || m.total >= MaxSharedPasskeys {
		return false
	}
	m.seen[key] = true
	m.perAnchor[p.Anchor]++
	m.total++
	return true
}

// ownCred is an existing shared passkey of anchor.
func ownCred(ps *cluster.PasskeyState, id []byte, anchor string) (*cluster.SyncedPasskey, error) {
	if err := validCredID(id); err != nil {
		return nil, err
	}
	if err := ValidAnchor(anchor); err != nil {
		return nil, err
	}
	p := ps.Creds[CredKey(id)]
	if p == nil || p.Anchor != anchor {
		return nil, errors.New("no such passkey")
	}
	return p, nil
}

func applyPasskeyUpdate(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyUpdateBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps, err := sharing(s, c.Proposer)
	if err != nil {
		return err
	}
	p, err := ownCred(ps, b.ID, b.Anchor)
	if err != nil {
		return err
	}
	if b.Name == nil && b.Passwordless == nil {
		return errors.New("nothing to change")
	}
	if b.Name != nil {
		if err := validPasskeyName(*b.Name); err != nil {
			return err
		}
	}
	if b.Passwordless != nil && *b.Passwordless {
		if !uvFlag(p.Flags) {
			return errors.New("a passkey that didn't verify the person can't sign in without the password")
		}
		if p.CloneWarning != nil {
			return errors.New("this passkey was turned off")
		}
	}
	if b.Name != nil {
		p.Name = *b.Name
	}
	if b.Passwordless != nil {
		p.Passwordless = *b.Passwordless
	}
	return nil
}

// usableShared counts anchor's passkeys that work (the shared base, no
// clone warning), other than those in skip.
func usableShared(ps *cluster.PasskeyState, anchor string, skip map[string]bool) int {
	n := 0
	for k, p := range ps.Creds {
		if p.Anchor == anchor && p.RPID == ps.Base && p.CloneWarning == nil && !skip[k] {
			n++
		}
	}
	return n
}

func applyPasskeyRemove(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyRemoveBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps, err := sharing(s, c.Proposer)
	if err != nil {
		return err
	}
	if len(b.IDs) == 0 || len(b.IDs) > MaxPasskeyBatch {
		return fmt.Errorf("passkey.remove carries 1-%d passkeys", MaxPasskeyBatch)
	}
	skip := map[string]bool{}
	for _, id := range b.IDs {
		if _, err := ownCred(ps, id, b.Anchor); err != nil {
			return err
		}
		skip[CredKey(id)] = true
	}
	if b.KeepOne && usableShared(ps, b.Anchor, skip) == 0 {
		return ErrLastSharedPasskey
	}
	for k := range skip {
		delete(ps.Creds, k)
		ps.Removed = tombstoneRemoved(ps.Removed, k, b.Anchor, c.Time)
	}
	if anchorCount(ps, b.Anchor) == 0 {
		delete(ps.Handles, b.Anchor)
	}
	return nil
}

func applyPasskeyPurge(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyPurgeBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	if err := ValidAnchor(b.Anchor); err != nil {
		return err
	}
	ps := s.Passkeys
	if ps == nil {
		// Nothing shared now: remembered, so the anchor's passkeys a
		// server still holds never come back (decision 560).
		ps = &cluster.PasskeyState{}
		s.Passkeys = ps
	}
	ps.Purged = tombstone(ps.Purged, b.Anchor, c.Time)
	for k, p := range ps.Creds {
		if p.Anchor == b.Anchor {
			delete(ps.Creds, k)
		}
	}
	delete(ps.Handles, b.Anchor)
	return nil
}

func applyPasskeyUsed(s *cluster.Snapshot, c cluster.Command) error {
	var b PasskeyUsedBody
	if err := decodeBody(c, &b); err != nil {
		return err
	}
	ps, err := sharing(s, c.Proposer)
	if err != nil {
		return err
	}
	p, err := ownCred(ps, b.ID, b.Anchor)
	if err != nil {
		return err
	}
	if p.RPID != ps.Base {
		return errors.New("this passkey is for another base domain")
	}
	if p.CloneWarning != nil {
		return errors.New("this passkey was turned off: it may have been copied")
	}
	if b.Passwordless && !p.Passwordless {
		return errors.New("this passkey may not sign in without the password")
	}
	t := c.Time
	if b.SignCount > p.SignCount || (b.SignCount == 0 && p.SignCount == 0) {
		p.SignCount, p.LastUsed, p.LastUsedVia = b.SignCount, &t, c.Proposer
		return nil
	}
	// The counter didn't go above the highest any member accepted: a copy
	// of the authenticator, or the same answer used twice. The passkey is
	// turned off everywhere; the proposer refuses the sign-in.
	p.CloneWarning, p.CloneWarningVia = &t, c.Proposer
	return nil
}
