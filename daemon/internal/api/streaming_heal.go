package api

// Healing a streaming port-set clash after a failover (decisions 535-537):
// two published HA VMs with one port set on one server are neither
// forwarded (decision 506). Every 30 seconds hardyd asks root for such
// clashes and moves one VM to a free port set, as publishing does: root
// changes its port setting (the one there first keeps its set), hardyd
// moves Sunshine in the VM through its pinned API and waits for it, root
// forwards both, and the administrator is told the moved VM's new
// Moonlight address. When no VM can be moved (none reachable, or set up
// before port sets) or no set is free, both stay unforwarded and an alert
// says why, once per clash.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/ports"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/vms"
)

// JobKindVMStreamReslot moves a published VM's streaming to another port
// set because another published VM here has its own (a system job).
const JobKindVMStreamReslot = "vms.streaming.reslot"

// streamHealEvery is how often clashes are looked for.
var streamHealEvery = 30 * time.Second

// streamHeal remembers what was alerted (once per clash and reason) and
// which VMs are being moved.
type streamHeal struct {
	mu       sync.Mutex
	alerted  map[string]string
	inflight map[string]bool
	// backoff are the clashes a move failed for: not tried again until the
	// clash set changes (decision 538).
	backoff map[string]bool
}

var streamHealing streamHeal

type vmStreamReslotParams struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	From    int    `json:"from"`
	Cluster bool   `json:"cluster,omitempty"`
	// Key is the clash it heals (its slot and VMs).
	Key   string `json:"key,omitempty"`
	Names string `json:"names,omitempty"`
}

// chooseReslot is the VM of a clash that moves: the ones that came later
// first (VMs[0] was here first and keeps the set), then the first; a VM
// moves only when its setup covers every port set and its guest is
// reachable (its Sunshine is moved through its own API). nil, and why,
// when none can.
func chooseReslot(c vms.StreamingClash) (*vms.StreamingClashVM, string) {
	if len(c.VMs) < 2 {
		return nil, ""
	}
	order := append(slices.Clone(c.VMs[1:]), c.VMs[0])
	var why []string
	for i := range order {
		v := order[i]
		switch {
		case !v.AllSlots:
			why = append(why, v.Name+"'s game streaming was set up before HardlineOS could give a VM other ports")
		case v.Address == "":
			p := v.Problem
			if p == "" {
				p = "its address isn't known"
			}
			why = append(why, v.Name+" can't be reached ("+p+")")
		default:
			return &v, ""
		}
	}
	return nil, strings.Join(why, "; ")
}

func clashKey(c vms.StreamingClash) string {
	ids := make([]string, 0, len(c.VMs))
	for _, v := range c.VMs {
		ids = append(ids, v.ID)
	}
	slices.Sort(ids)
	return strconv.Itoa(c.Slot) + ":" + strings.Join(ids, ",")
}

func clashNames(c vms.StreamingClash) string {
	n := make([]string, 0, len(c.VMs))
	for _, v := range c.VMs {
		n = append(n, v.Name)
	}
	return strings.Join(n, " and ")
}

// RunStreamingHeal looks for streaming port-set clashes until ctx ends.
func (s *Server) RunStreamingHeal(ctx context.Context) {
	if s.cfg.Priv == nil || s.cfg.Jobs == nil || s.stream == nil {
		return
	}
	t := time.NewTicker(streamHealEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.healStreaming(ctx)
	}
}

// healStreaming is one look: a re-slot job for each clash one VM of which
// can move, an alert (once) for each that can't.
func (s *Server) healStreaming(ctx context.Context) {
	var res priv.StreamingClashesResult
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	err := s.cfg.Priv.Call(cctx, priv.OpVMsStreamingClashes, struct{}{}, &res)
	cancel()
	if err != nil {
		s.log.Debug("vms: looking for streaming port clashes", "err", err)
		return
	}
	h := &streamHealing
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.alerted == nil {
		h.alerted, h.inflight, h.backoff = map[string]string{}, map[string]bool{}, map[string]bool{}
	}
	present := map[string]bool{}
	for _, c := range res.Clashes {
		key := clashKey(c)
		present[key] = true
		if h.backoff[key] {
			continue // a move failed for it (alerted): until the clash changes
		}
		v, why := chooseReslot(c)
		if v == nil {
			if why != "" && h.alerted[key] != why {
				h.alerted[key] = why
				s.streamAlert(notify.SeverityWarning, clashNames(c)+" aren't streamed over NetBird",
					fmt.Sprintf("They use the same streaming ports (%d) on this server since a failover, so neither is forwarded, and HardlineOS can't move one to other ports: %s. Turn publishing off and on again for one of them once it can be reached.", ports.StreamingSlot(c.Slot).Base, why))
			}
			continue
		}
		if h.inflight[v.ID] {
			continue
		}
		p := vmStreamReslotParams{ID: v.ID, Name: v.Name, From: c.Slot, Cluster: v.Cluster, Key: key, Names: clashNames(c)}
		if _, err := s.cfg.Jobs.Submit(ctx, JobKindVMStreamReslot, "Give "+v.Name+" other streaming ports", p, nil); err != nil {
			s.log.Warn("vms: starting a streaming port move", "vm", v.ID, "err", err)
			continue
		}
		h.inflight[v.ID] = true
	}
	for k := range h.alerted {
		if !present[k] {
			delete(h.alerted, k)
		}
	}
	for k := range h.backoff {
		if !present[k] {
			delete(h.backoff, k)
		}
	}
}

// reslotFailed backs a clash off after a failed move and alerts once per
// clash and reason (review M2): a move root refuses isn't retried every
// 30 s, only once the clash set changes.
func (s *Server) reslotFailed(p vmStreamReslotParams, err error) {
	h := &streamHealing
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.alerted == nil {
		h.alerted, h.inflight, h.backoff = map[string]string{}, map[string]bool{}, map[string]bool{}
	}
	if p.Key == "" {
		return
	}
	h.backoff[p.Key] = true
	why := err.Error()
	if h.alerted[p.Key] == why {
		return
	}
	h.alerted[p.Key] = why
	names := p.Names
	if names == "" {
		names = p.Name
	}
	s.streamAlert(notify.SeverityWarning, "Game streaming: "+p.Name+" wasn't moved to other ports",
		fmt.Sprintf("%s used the same streaming ports on this server since a failover, and moving %s to other ports failed: %s. HardlineOS tries again only when the VMs sharing them change; publish %s again once this is sorted out.", names, p.Name, why, p.Name))
}

func (s *Server) streamAlert(sev, title, body string) {
	if s.cfg.Alerts == nil {
		return
	}
	s.cfg.Alerts.Notify(context.Background(), notify.Event{Kind: "vms.streaming", Severity: sev, Title: title, Body: body, Link: "cluster", Time: time.Now()})
}

// runStreamReslot moves one VM's streaming to a free port set: root's
// choice, the approval of an HA VM's exactly that change, Sunshine moved
// in the guest, and the administrator told the new Moonlight address.
func (s *Server) runStreamReslot(pc *priv.Client) jobs.RunFunc {
	return func(jc *jobs.Context) (any, error) {
		var p vmStreamReslotParams
		if err := jc.Params(&p); err != nil {
			return nil, err
		}
		defer func() {
			streamHealing.mu.Lock()
			delete(streamHealing.inflight, p.ID)
			streamHealing.mu.Unlock()
		}()
		res, err := s.reslot(jc, pc, p)
		detail := fmt.Sprintf("from port set %d", p.From)
		if res != nil {
			detail += fmt.Sprintf(" to %d (base %d)", res.Slot, res.Base)
		}
		e := audit.Entry{Actor: "HardlineOS", Action: "vms.streaming.reslot", Target: p.ID, Outcome: audit.Success, Detail: detail}
		if err != nil {
			e.Outcome, e.Detail = audit.Failure, detail+": "+err.Error()
		}
		if s.audit != nil {
			if aerr := s.audit.Record(context.WithoutCancel(jc), e); aerr != nil {
				s.log.Error("audit write failed", "action", e.Action, "err", aerr)
			}
		}
		if err != nil {
			s.reslotFailed(p, err)
			return nil, err
		}
		return res, nil
	}
}

func (s *Server) reslot(jc *jobs.Context, pc *priv.Client, p vmStreamReslotParams) (*vms.StreamingReslotResult, error) {
	jc.Progress(10, "Choosing other streaming ports")
	ref := cluster.WorkloadRef{Kind: cluster.KindVM, ID: p.ID}
	if p.Cluster {
		// An HA VM is moved only when it is placed here with its stored
		// settings the approved ones, so root never saves a change the
		// cluster can't approve (review L1, decision 538).
		svc := clusterSpecs.Load()
		if svc == nil {
			return nil, errors.New("the cluster service isn't running on this server")
		}
		if err := svc.ApprovedHere(jc, ref); err != nil {
			return nil, err
		}
	}
	var res vms.StreamingReslotResult
	if err := call(jc, pc, time.Minute, priv.OpVMsStreamingReslot, vms.StreamingReslotArgs{ID: p.ID, From: p.From}, &res); err != nil {
		return nil, err
	}
	if p.Cluster {
		// An HA VM: exactly root's change is approved (decision 536).
		svc := clusterSpecs.Load()
		self, _ := svc.Parts.Membership.Self()
		actor := cluster.Actor{Kind: "system", Name: "HardlineOS (streaming ports moved)", Via: self.ID}
		if err := svc.ApproveTransition(jc, ref, res.HashBefore, res.HashAfter, actor); err != nil {
			return &res, fmt.Errorf("its new ports aren't approved in the cluster (%w); it won't start elsewhere until its settings are saved again", err)
		}
	}
	jc.Progress(40, fmt.Sprintf("Moving Sunshine in %s to its new ports (%d)", p.Name, res.Base))
	warn, err := s.ensureSunshinePort(jc, p.ID)
	if err == nil && warn != "" {
		err = errors.New(warn)
	}
	if err != nil {
		return &res, fmt.Errorf("it got other ports (%d), but moving Sunshine in the VM failed: %w; publish it again once it runs", res.Base, err)
	}
	addr := ""
	var info vms.StreamingInfo
	if call(jc, pc, 30*time.Second, priv.OpVMsStreamingInfo, priv.VMRef{ID: p.ID}, &info) == nil && info.NetBirdAddress != "" {
		addr = info.NetBirdAddress + ":" + strconv.Itoa(res.Base)
	}
	body := fmt.Sprintf("A failover put it on a server where another published VM had its streaming ports, so HardlineOS gave it other ones (base %d). ", res.Base)
	if addr != "" {
		body += "In Moonlight, add this server again as " + addr + " to stream it (the old entry stops working)."
	} else {
		body += fmt.Sprintf("In Moonlight, add this server again with :%d after its NetBird address to stream it.", res.Base)
	}
	s.streamAlert(notify.SeverityWarning, "The Moonlight address of "+p.Name+" changed", body)
	jc.Progress(100, "Streamed on its new ports")
	return &res, nil
}
