package vms

// Healing a streaming port-set clash after a failover (decision 535): two
// published HA VMs that had the same port set on different servers can
// land on one server; neither is forwarded then (decision 506). Root
// reports such clashes with what decides which VM moves (the one that was
// here first keeps its set), and moves one VM's set when hardyd asks:
// only a published VM running here that still clashes, whose setup covers
// every port set, to the lowest set no other published VM of this server
// has and no app holds a port of. hardyd then moves Sunshine in the VM
// there through its pinned API, as it does when a VM is published.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/ports"
	"github.com/hardyos/hardyos/daemon/internal/rootfile"
)

// streamSeenFile keeps when published VMs were first seen running here.
const streamSeenFile = "seen.json"

// StreamingClashVM is one published VM in a clash.
type StreamingClashVM struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slot int    `json:"slot"`
	// AllSlots: its setup lets the server reach every port set's web page
	// (only such a VM can be moved to another set).
	AllSlots bool `json:"allSlots"`
	// Cluster: an HA VM (its changed settings are approved in the cluster).
	Cluster bool `json:"cluster"`
	// Since is when this server first saw it published and running.
	Since time.Time `json:"since"`
	// Address is its verified address ("" not reachable: Problem says why).
	Address string `json:"address,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// StreamingClash is a port set two or more published VMs running here
// have; VMs are in order: the first was here first and keeps the set.
type StreamingClash struct {
	Slot int                `json:"slot"`
	VMs  []StreamingClashVM `json:"vms"`
}

// StreamingReslotArgs moves VM ID off port set From (it must still share
// it with another published VM running here).
type StreamingReslotArgs struct {
	ID   string `json:"id"`
	From int    `json:"from"`
}

// StreamingReslotResult is the port set it got, and (an HA VM) its
// settings' hash before and after the change, which hardyd approves
// exactly (decision 536).
type StreamingReslotResult struct {
	Slot       int    `json:"slot"`
	Base       int    `json:"base"`
	HashBefore string `json:"hashBefore,omitempty"`
	HashAfter  string `json:"hashAfter,omitempty"`
}

func streamPublished(st *stored) bool {
	return st.spec.StreamingSetUp() && st.spec.Streaming.Remote && len(st.spec.Streaming.Peers) > 0
}

// streamSince records when published, running VMs were first seen here
// (and forgets the others).
func (m *Manager) streamSince(running []*stored) map[string]time.Time {
	m.streamSeenMu.Lock()
	defer m.streamSeenMu.Unlock()
	if m.streamSeen == nil {
		// Kept in root's run folder, so a restart of hardyd-priv (VMs keep
		// running) doesn't make every VM "new" (review L3, decision 538); a
		// reboot starts every VM again anyway.
		m.streamSeen = map[string]time.Time{}
		if b, err := rootfile.ReadFile(m.sys(filepath.Join(StreamRunDir, streamSeenFile))); err == nil {
			_ = json.Unmarshal(b, &m.streamSeen)
		}
	}
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	keep := map[string]time.Time{}
	changed := false
	for _, st := range running {
		t, ok := m.streamSeen[st.spec.ID]
		if !ok {
			t, changed = now, true
		}
		keep[st.spec.ID] = t
	}
	if len(keep) != len(m.streamSeen) {
		changed = true
	}
	m.streamSeen = keep
	if changed {
		if dir, err := m.streamDir(); err == nil {
			b, _ := json.Marshal(keep)
			if err := rootfile.WriteAtomic(m.sys(filepath.Join(dir, streamSeenFile)), b, 0o600); err != nil {
				m.log().Warn("vms: keeping when published VMs were first seen", "err", err)
			}
		}
	}
	out := make(map[string]time.Time, len(keep))
	for k, v := range keep {
		out[k] = v
	}
	return out
}

// publishedRunning are the published VMs running here.
func (m *Manager) publishedRunning(ctx context.Context, all []*stored) []*stored {
	var out []*stored
	for _, st := range all {
		if streamPublished(st) && m.state(ctx, st.spec.ID) == "running" {
			out = append(out, st)
		}
	}
	return out
}

// StreamingClashes lists the port sets published VMs running here share.
func (m *Manager) StreamingClashes(ctx context.Context) ([]StreamingClash, error) {
	all, err := m.all(ctx)
	if err != nil {
		return nil, err
	}
	pub := m.publishedRunning(ctx, all)
	since := m.streamSince(pub)
	by := map[int][]*stored{}
	for _, st := range pub {
		by[st.spec.Streaming.Slot] = append(by[st.spec.Streaming.Slot], st)
	}
	out := []StreamingClash{}
	for slot, l := range by {
		if len(l) < 2 {
			continue
		}
		c := StreamingClash{Slot: slot}
		for _, st := range l {
			v := StreamingClashVM{ID: st.spec.ID, Name: st.spec.Name, Slot: slot, AllSlots: st.spec.Streaming.AllSlots, Cluster: st.cluster != nil,
				Since: since[st.spec.ID]}
			if a, err := m.vmAddress(ctx, st); err != nil {
				v.Problem = err.Error()
			} else {
				v.Address = a.String()
			}
			c.VMs = append(c.VMs, v)
		}
		// The one that was here first keeps the set; then a server's own
		// VM before an HA VM that came here; then by id.
		sort.SliceStable(c.VMs, func(i, j int) bool {
			a, b := c.VMs[i], c.VMs[j]
			if !a.Since.Equal(b.Since) {
				return a.Since.Before(b.Since)
			}
			if a.Cluster != b.Cluster {
				return !a.Cluster
			}
			return a.ID < b.ID
		})
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out, nil
}

// ReslotStreaming gives a published VM another port set because another
// published VM running here has its own (decision 535).
func (m *Manager) ReslotStreaming(ctx context.Context, a StreamingReslotArgs) (*StreamingReslotResult, error) {
	vmUnlock, err := m.lockValid(a.ID)
	if err != nil {
		return nil, err
	}
	m.streamPick.Lock()
	unlock := func() { m.streamPick.Unlock(); vmUnlock() }
	st, err := m.find(ctx, a.ID)
	if err != nil {
		unlock()
		return nil, err
	}
	if !streamPublished(st) || m.state(ctx, a.ID) != "running" {
		unlock()
		return nil, Problems{st.spec.Name + " isn't published for game streaming and running here"}
	}
	if st.spec.Streaming.Slot != a.From || !ports.ValidStreamingSlot(a.From) {
		unlock()
		return nil, Problems{fmt.Sprintf("%s uses other streaming ports already", st.spec.Name)}
	}
	if !st.spec.Streaming.AllSlots {
		unlock()
		return nil, Problems{st.spec.Name + "'s game streaming was set up before HardlineOS could give a VM other ports, so it can only use the standard ones"}
	}
	all, err := m.all(ctx)
	if err != nil {
		unlock()
		return nil, err
	}
	clash := slices.ContainsFunc(m.publishedRunning(ctx, all), func(o *stored) bool {
		return o.spec.ID != a.ID && o.spec.Streaming.Slot == a.From
	})
	if !clash {
		unlock()
		return nil, Problems{st.spec.Name + " no longer shares its streaming ports with another VM here"}
	}
	slot, err := pickStreamingSlot(st, all, m.appHostPorts(ctx))
	if err != nil {
		unlock()
		return nil, err
	}
	if slot == a.From {
		unlock()
		return nil, Problems{"no other streaming ports are free on this server"}
	}
	res := &StreamingReslotResult{Slot: slot, Base: ports.StreamingSlot(slot).Base}
	if st.cluster != nil {
		if res.HashBefore, err = SpecHash(&st.spec); err != nil {
			unlock()
			return nil, err
		}
	}
	s := *st.spec.Streaming
	s.Slot = slot
	st.spec.Streaming = &s
	if err := m.saveSpec(st); err != nil {
		unlock()
		return nil, err
	}
	if st.cluster != nil {
		if res.HashAfter, err = SpecHash(&st.spec); err != nil {
			unlock()
			return nil, err
		}
	}
	m.log().Warn("vms: game streaming port set moved: another published VM here had it", "id", a.ID, "from", a.From, "slot", slot, "base", res.Base)
	unlock()
	if err := m.syncStreaming(ctx); err != nil {
		m.log().Warn("vms: game streaming forwarding", "err", err)
	}
	return res, nil
}
