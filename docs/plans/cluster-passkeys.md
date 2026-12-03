# Passkeys across the cluster — plan

Phase 10, branch `phase10/cluster-passkeys`, decisions 550-559, migration
`0200_cluster_passkeys.sql`. Builds on passkeys (decisions 540-549,
[passkeys.md](passkeys.md)) and the cluster (decisions 365-399, 470-475,
480-539, [cluster.md](cluster.md)). Supersedes decision 543's "not
synced". The owner's decisions (2026-12-02): sync through Raft, one shared
base domain, domain accounts only, removals and clone warnings everywhere
at once, a member that can't confirm the latest state refuses.

## 1. The shared base and who takes part (decision 551)

- `PasskeyState.Base` in the replicated state, set by an administrator
  (Cluster › Servers › Passkeys, `PUT /cluster/passkeys`, entry
  `passkey.base`). Default: none (every passkey is its server's own, as
  before). Changing it or turning it off empties the shared state (those
  passkeys can't work under another RP ID); with passkeys shared the
  current base must be typed.
- A member **takes part** when its own passkey base (Remote Access's, else
  the hostnames', decision 542) equals `Base` and its desktop label is
  registered under it (`passkey.member`, proposed by the member itself;
  unique per base, never `sso`). It withdraws itself when its base
  changes; `member.remove` drops it.
- Origins don't change: each member still accepts exactly
  `https://<its own desktop>.<base>` and `https://sso.<base>` (the request
  came to it for that name over a trusted certificate: it serves it),
  never app hosts or other members' desktops. A ceremony is begun and
  verified by the member whose origin the browser is on; passkey
  ceremonies are never relayed (`/auth/*` isn't relayed, and `passkeyRP`
  refuses a relayed request). Cross-member verification is never needed:
  the public key is in every member's copy.

## 2. The state (decision 552)

`Snapshot.Passkeys`: `Base`, `Members` (node → desktop), `Creds` (by
credential id: id, anchor, user handle, COSE public key, sign count,
AAGUID, transports, format, flags, RP ID, name, passwordless, created,
added via, last used + via, clone warning + via), `Handles` (anchor → the
handle new passkeys of that account get). No username, no address, nothing
secret; the witness applies it too. Entries: `passkey.base`, `.member`,
`.add`, `.migrate`, `.update`, `.remove`, `.purge`, `.used`, all signed by
HardyOS members (never the witness), level 1 (clusters first ship in 0.5.0:
no earlier build can be a member). The applier validates everything:
credential id 16-1023 bytes, handle 1-64, public key ≤ 2048 bytes and
parsed as COSE, AAGUID 0/16 bytes, ≤ 8 transports `[a-z-]`, format, RP ID
= Base, name 1-64 runes without control characters, passwordless only
with the UV flag, anchor a lower-case GUID or a SID, 20 per anchor, 1000 in
all, 20 per batch; strict JSON. A malformed entry is refused on every node
(a panic in an applier is a refusal, decision 366).

## 3. Copies on each member (decision 553)

- `user_webauthn.synced = 1` rows are this server's copies; only
  `auth.Passkeys.ApplySynced` writes them, in one `BEGIN IMMEDIATE`
  transaction. A copy exists for a shared passkey only when exactly one
  domain account row here has that recorded anchor. No recorded anchor:
  no copy (`password_first`, as decision 541). Local accounts: never.
- `user_webauthn.handle`: a passkey made with a handle that isn't this
  server's for the account (another member's, or kept after leaving);
  second factor and passwordless check the assertion's handle against it.
- Every existing check reads the copies (MFA.Active, last-factor counts,
  LosingAccounts). Lists say `scope` (`cluster`/`server`) and why
  (`scopeReason`).
- `passkeysync.Service` (hardyd): follows the state (Raft events + every
  30 s, and before every passkey operation), registers this member,
  migrates, purges pending, and turns copies into own passkeys on leave.

## 4. Changes and sign-ins (decisions 554, 555)

- Add, rename, passwordless on/off, remove, admin remove (one or all), 2FA
  reset (API) and re-anchoring purge are entries **committed before the
  request answers**; the local copy follows. No quorum: refused
  (`no_quorum`), nothing changes.
- **Every use of a shared passkey** (second factor or passwordless) is a
  `passkey.used` entry committed before it's accepted. Its applier
  refuses a passkey that's gone, of another anchor, clone-warned, or not
  passwordless when used so; and accepts the counter only if it's above
  the highest the cluster accepted (or 0 on both sides), otherwise marks
  a clone warning in the state (off everywhere). So a stale member (copy
  behind, partitioned, lagging) can't accept a removed or cloned passkey:
  the leader's log decides. A member without quorum (or whose commit
  times out, 8 s) refuses with `passkey_cluster_unreachable` and points to
  the authenticator app, recovery codes and password; while it has no
  quorum lease it doesn't even offer shared passkeys.
- Why not per-member counters with a max: the max would be read from
  possibly stale state; committing the use is the only way two members
  can't both accept the same counter. Cost: a sign-in waits for one Raft
  commit (milliseconds on a LAN).

## 5. Keeping a factor (decision 556)

`passkey.remove` carries `keepOne` when the remover is an administrator
with no authenticator app and no working own passkey on the proposing
member; the applier refuses when no usable shared passkey of that anchor
would be left, atomically in the log (two members can't each remove one
of the last two). Recovery codes and authenticator apps stay per server
(they're secrets); an account that loses its last factor on another
member follows that member's rules (admins enroll at the next sign-in).

## 6. Migration and leaving (decision 557)

- Joining/sharing: once a member takes part it proposes its own passkeys
  of domain accounts made for the base (anchor = recorded anchor) in
  batches (`passkey.migrate`); the same credential with the same anchor
  and key merges (higher counter, earlier clone warning); the same id
  with another anchor or key turns the shared one off and the local one
  too (fail closed). Others (other base, local accounts) stay own.
- Leaving/dissolving: `member.Service.Leaving` hooks freeze the copies,
  then the copies made for the server's own base become own passkeys
  (with their handles) from the state as of the leave; the rest go. A
  member removed by others, or whose base changes, drops its copies (the
  existing `passkeys_would_stop` warning covers base changes).
- `hardyctl reset-2fa` can't reach the cluster: the copies go locally,
  `passkey_sync_pending` keeps them from coming back, hardyd purges them
  from the cluster as soon as it can.

## 7. Re-anchoring (decision 558)

Before a password sign-in gives a domain account row to another
directory object (decision 541), `PurgeAnchor(old)` commits
`passkey.purge`; failing that, the re-anchoring fails (fail closed). The
same transaction as before removes everything local; leftover copies get
a pending purge.

## 8. Limits, audit, jobs (decision 559)

- Per account (anchor): 30 changes in 10 minutes; per member: 5 passkey
  entries a second (burst 60), under the leader's 20/s per member (372).
  Uses are bounded by the existing sign-in limits.
- Synchronous under decision 69/548, audited on the member that made the
  change (`auth.passkey.*`, `users.passkey.remove`, `cluster.passkeys.base`,
  `cluster.passkeys.member`, `auth.passkey.share`, `auth.passkey.unshare`);
  the log entry carries the actor and proposer.
- Sessions of an account that lost a passkey removed on another member end
  on this one too.

## 8a. Review of #55 (decisions 560-562, migration 0201)

- Copies go only on positive evidence (a removal or purge tombstone in
  the state, or a removal here); anything else keeps the copy *dormant*
  (`user_webauthn.dormant`): it never signs in, still counts as a factor.
  Unknown state is not an empty one.
- Tombstones `Removed` (credential ids) and `Purged` (anchors, with time)
  in `PasskeyState`, 5000 each, kept across base changes; `passkey.migrate`
  and `passkey.add` respect them. Leaving detaches every copy
  (`detached_at`) instead of deleting any; detached rows are never shared
  again automatically.
- A credential-id clash never turns someone else's passkey off.
- `passkey.base` carries `from` and `confirm`, checked by the applier.
- Purges get their own proposal budget; the per-account limiter prunes.
- No app is served at a member's desktop label under the shared base.

## 9. Tests

- `cluster/state`: validation, base/member rules, counters across
  members, clone, remove/keepOne race, purge, migrate merge/conflict,
  replay, determinism and snapshot round-trip.
- `passkeysync`: three servers on one log with their own databases and a
  software authenticator: add on one/sign in on others, local-account
  exclusion, mapping by anchor, removal with a lagging member, partition,
  clone across members, migration, leave, purge fail-closed, keepOne,
  churn, offline reset.
- `cluster/e2e` `TestClusterPasskeys` (CI, Cluster (namespaces) job): a
  real three-server Raft cluster: add on nas, sign in on c1 and c2, remove
  on c1 → refused on nas and c2 at once, c2 cut off → refused with the
  fallback, back after healing.
- vitest: the scope labels and the cluster card's wording.
