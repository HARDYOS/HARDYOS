# Cluster leftovers (Phase 10): shared folders back with "Make local again", streaming port sets that heal after a failover

Two gaps docs/plans/cluster-gaps-2.md left ("Not done"). Decisions
530-539. No migration (the conversion record's options hold the new
fields; root's rules are dataset properties).

## 1. "Make local again" for apps that use shared folders

**Before.** "Make highly available" took an app's shared folders to the
storage server (decision 500); "Make local again" refused such an app.

**Flow** (decision 530), inside `cluster.ha.local` on the chosen compute
server, the forward direction's steps the other way round:

| Phase | What happens |
|---|---|
| check | Each shared folder the app uses (asked of the server running it) is checked (decision 532, refused with the folder named). |
| share-copy | Each folder snapshotted on the storage server (`hardyos-ha-<conv>s<i>-pre<N>`) and sent into this server's incoming copy while people still use it (resumable single-dataset streams). |
| stop, mode, snapshot, copy | The app, as before. |
| share-hold | Looked at again; each folder taken out of the cluster (`storage.share` off: compute servers unmount it), then **held** on the storage server (`ha/share/hold`, decision 531). |
| share-final | Each folder's final snapshot and increment. |
| share-adopt | This server adopts each folder **held** (read-only, unmounted, its conversion's mark) with the storage server's settings, read fresh from the held folder. |
| remove | `workload.remove` (only when every folder is held there and adopted here). From here on only forward. |
| park-storage | The app's cluster copy, then each folder's storage copy parked: only while this conversion holds it, not while exported, refused when written after its final snapshot, never with an expiry (decision 533). |
| share-release | Only once every storage copy is recorded as parked, this server lets go of its copies (`shares.ha.hold` release with the released mark): mounted, file sharing takes them up. |
| adopt | The app; its compose file rewritten from the storage server's folder (`/mnt/hc/<pool>/shares/<id>`) to this server's, every folder named. |
| start | As before; the storage copies get the app copy's grace period once the app ran here (Cleanup if it was off). |

**Checks** (decision 532), refused per folder with the reason: it isn't a
storage-server folder used in the cluster; it is the VMs' ISO library; it
isn't mounted there (another conversion may hold it); another app has it
on the storage server (its app grants); another cluster app uses it (each
cluster app's server is asked, `ha/app-shares`; one that doesn't answer
is a refusal, never a guess); one of the storage server's backup or
replication tasks includes it (`storagesvc.Service.ShareTasks`); this
server has a shared folder of that id or name; its permissions name
domain accounts and this server isn't in the storage server's domain;
more than 512 snapshots; this server's apps pool lacks room (+10 %).
Notes: it is shared on the network from this server afterwards; web
links made on the storage server stop. `GET
/cluster/workloads/{kind}/{id}/local` answers the same for the dialog.

**Holding on the storage server** (decision 531): `ha/share/hold`
(an administrator's signed request from an active compute server) refuses
a folder still in `ClusterShares`, runs the storage agent's pass, then
`shares.ha.hold`: SMB closes it and its open files, NFS stops exporting it,
SFTP lets go, read-only, `canmount=noauto`, marked, unmounted; a file
still open means no hold. A held folder lists as not mounted, so File
Manager, WebDAV, backups and apps leave it alone. Root now refuses any
`shares.ha.hold` of a folder still exported to compute servers
(`san.Root.ShareInUse`).

**Root's rules** (decision 533): hacopy kind `share` is adopted on either
side (held, settings checked, never over an id or name the server has).
The storage server's folder is parked either with a conversion's mark
expected (the forward direction's aside, as before) or while held by the
park's own conversion (make local), then never with an expiry.

**Failure, Abandon, Resume** (decision 534):

- Before `workload.remove` a failure gives everything back by itself,
  the way the forward direction does before its park: this server's held
  copies go aside for an hour first (the storage server's are still the
  folders), then the storage server lets go of its holds and the folders
  go back in the cluster, then the app is requested as it was. If a hold
  can't be let go of, the app stays stopped (alerted) rather than starting
  without its folder.
- **Abandon** (before the removal) does the same, and also drops what was
  arriving here and removes the conversion's snapshots on the storage
  server.
- **Resume** carries on from the recorded phase; each step is idempotent
  (adopt asked again, park asked again finds the copy the conversion
  parked, release only of its own hold).
- After the removal only forward, as for every "make local" (decision
  482): there is no Undo, because undoing would register the workload in
  the cluster again, which is a new "Make highly available".

## 2. Streaming port sets that heal after a failover

**Before.** Two published HA VMs with one port set on one server: neither
was forwarded until one was published again (decision 506).

**Now** (decisions 535-537): every 30 s hardyd asks root
(`vms.streaming.clashes`) for port sets that published VMs running here
share. Root orders each clash: the VM it saw running here first keeps the
set (then a server's own VM before an HA VM, then by id), and reports
each VM's verified address (or why not) and whether its setup covers every
set. hardyd picks the VM that moves: the later ones first, the first only
when no later one can, and only one that can be reached and is set up for
every set. A system job (`vms.streaming.reslot`, audited) asks root to move
it (`vms.streaming.reslot`: only a published VM running here that still
clashes on that set, set up for every set, to the lowest set no other
published VM of this server has and no app holds a port of), approves an
HA VM's exactly that change (hash before and after, `ApproveTransition`),
moves Sunshine in the guest through its pinned API (as publishing does)
and notifies the administrator of the new Moonlight address
(`<NetBird address>:<base>`). When no VM can move, or no set is free, both
stay unforwarded and an alert says why, once per clash.

## Tests

Go unit tests with fakes: root's share rules (adopt on this server's side
held; the storage server's folder parked only under its own conversion's
hold, not exported, not written since, no expiry), the storage peer API
(hold only for an administrator, only a shared folder, only out of the
cluster; snapshots; sends; RefuseChanged reaches root), the conversion
(the whole flow's order, refusals per folder, give up and Abandon, aside
before letting go), the streaming clash order and re-slot rules, the
heal loop and job against a fake Sunshine. CI's Cluster (namespaces) job
runs `TestHAShareLocalIntegration` (real ZFS: pre copy while written, hold,
final increment, adopted held with ACLs, park refusals, let go of here).
The Game streaming job's two-VM namespace test is the state after a move
(each VM on its own set); the move itself needs a guest's Sunshine and is
covered by the API test.

## After the security review (PR #53, decisions 538-539)

- **M1:** "Make local again" is refused while another compute member has
  an unfinished conversion of the workload (peer `ha/open`; for an app
  with shared folders a silent member is a refusal), checked again once
  the conversion's own record exists. A make-local that gives up puts
  every folder of the app that nobody holds, isn't parked and isn't in
  the cluster back in it, whoever took it out. App starts already refuse
  a cluster share that isn't in the mount table (`ShareResolver.Resolve`,
  asked before every start), now tested.
- **M2:** a failed streaming move is alerted once per clash and reason
  and not retried until the clash set changes.
- **L1:** an HA VM is moved only when placed here with its stored settings
  the approved ones.
- **L2:** conversion snapshots of shared folders on the storage server are
  audited.
- **L3:** "first seen" is kept in `/run/hardyos-streaming/seen.json`.
- **L4:** a shared folder not used in the cluster is sent only to the
  conversion holding it (root checks the hold).
- **Known gap 2:** the storage server lets go of a make-local's hold only
  while the cluster has its app; Resume after the removal that finds the
  hold ended takes it again (aside here, hold, new final snapshot in
  full, adopt held) before parking.

After the re-review (d97d7e0): a refusal by the in-job check gives
nothing back (no sweep, no request; a first attempt refused that way is
closed so it never blocks the winner); a hold is let go of when the app
left the cluster some other way (the conversion never removed it), and a
refused release alerts with the manual `zfs` steps; the redo's snapshot
number is saved before the folder is held again.

## Not done

- Nothing known.
