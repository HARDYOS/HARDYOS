# Architecture

HardlineOS is a Debian 13 system with a small set of HardlineOS services on top.
Every change to the system flows through one daemon, and every workload keeps
its data on one ZFS pool.

```
 Browser (web desktop) ─┐
 hardyctl (CLI) ────────┼──► hardyd (API, auth, jobs)  ──unix socket──►  hardyd-priv (root)
 Apps and sync clients ─┘        runs as user "hardyd"                    fixed operation allowlist
                                                                                │
                                         Docker apps · KVM VMs · SMB/NFS · Samba AD / Authentik
                                                                                │
                                                        ZFS data pool "tank" (datasets per app/user/share/VM)
                                                                                │
                                                   Debian 13 · kernel · OpenZFS · mirrored boot drive
```

## Components

| Component | Language | Runs as | Purpose |
| --- | --- | --- | --- |
| `hardyd` | Go | `hardyd` user | HTTP API, sessions, job queue, audit log, serves the web desktop |
| `hardyd-priv` | Go | root | Executes a fixed allowlist of privileged operations over `/run/hardyos/priv.sock` |
| `hardyctl` | Go | any | CLI over the same API (and the priv socket for recovery) |
| Web desktop | React + TypeScript | browser | macOS-style shell: menu bar, dock, windows, built-in apps |
| `@hardy/sdk` | TypeScript | browser | Contract between the shell and app windows |
| `@hardy/api-client` | TypeScript | browser | Typed client generated from `api/openapi.yaml` |

## Privilege boundary

`hardyd-priv` accepts a connection only when the peer's user ID (checked with
`SO_PEERCRED`) is root or the `hardyd` user. Each request names one operation;
unknown operations are rejected. Operations validate their own arguments and
never accept raw shell commands. The socket is mode `0660`, owned by
`root:hardyd`.

`/var/lib/hardyos` belongs to the `hardyd` account, so `hardyd` could replace
any file in it. hardyd-priv keeps some of its own state there (the boot
configuration, a waiting update, a waiting network change, a staged restore).
It only acts on such a file when root wrote it (root-owned, a regular file,
not writable by group or others: `internal/rootfile`), and it still checks
what's inside (an update may only remove its own boot environment; a network
undo only writes the network files).

## Sign-in and sessions

- Passwords are hashed with Argon2id. Five failed sign-ins in 15 minutes lock
  that IP and that username for 15 minutes. Domain accounts can sign in too
  (see Domain controller > Desktop sign-in with domain accounts).
- Sessions are random 256-bit tokens in an HttpOnly, Secure, SameSite=Strict
  cookie; only a SHA-256 hash is stored. They expire after 24 hours idle and
  30 days at most. Password changes and disabling an account end its sessions.
- State-changing requests must carry `X-HardyOS-Request: 1` (CSRF defense).
- Every state-changing action is written to the audit log.
- hardyd serves HTTPS on 443 with a self-signed certificate created on first
  start; port 80 redirects to it.

### Two-factor sign-in (decisions 440-449)

- `internal/auth` holds the factors: `totp.go` (RFC 6238), `mfa.go`
  (`user_totp`, `user_recovery_codes`; secrets sealed by an `auth.Sealer`,
  which hardyd backs with secretbox purpose `totp`), `challenge.go` (second
  steps in memory) and `apppasswords.go` (`app_passwords`). Migration
  `0090_totp.sql` also adds `mfa` to `sessions` and `oidc_browser_sessions`.
- `MFA.Requirement(user, outside)` says what a right password still needs:
  nothing, a code (`totp`), enrollment (`enroll`, an administrator past the
  grace period) or a setup code (`setup_code`, from outside without 2FA).
  `api.Server.outside` (`inside.go`) decides "outside": the app gateway, or
  an address that isn't home: this server itself only for hardyd's own
  connections (socket owner and inode from `/proc/net/tcp`), a LAN
  interface's private IPv4 / unique-local IPv6 network (global IPv6 only off
  the default-route interface), or NetBird's network while it's connected
  (minus its proxy peers). Docker, libvirt, the DC shim and the router's own
  address are outside; an administrator may trust the router (bound to its
  IP and MAC, package `router`), which `Server.notHome` still treats as not
  home for code buckets, the outside budget and own service passwords.
  `hardyctl setup-code` and `first-boot-code` (`hardyos-setup-code.service`)
  issue setup codes from the console. Wrong codes count per account and `auth.Origin` (home, or the
  outside address / IPv6 /64), with a rolling 60-day budget from outside
  (`user_totp_failures`) that stops codes from outside at 20 until a new
  password or a reset; `MFA.Notify` reaches administrators and the person.
- Grants record `browser_outside`; refresh without a second factor is refused
  for outside browsers, for public clients refreshing from outside and while
  enrollment is due. Per-app hosts' bind flow and host sessions
  (`__Host-hardyos_host`) go through the same session gate. Apps are
  published only with HardlineOS sign-in in front (`signsInWithHardyOS` names
  the exception, Photos).
- Desktop: `POST /auth/login` answers 202 with a challenge; `/auth/login/2fa`,
  `/auth/login/enroll` and `/auth/login/enroll/confirm` finish it. The session
  gate (`sessionGate`) refuses a session without `mfa` from outside and limits
  an administrator past the grace period to enrollment; app windows and VM
  consoles use the same gate.
- Sign-in provider: after the password, `/login/code`, `/login/setup` and
  `/login/enroll` (script-free pages, inline SVG QR code from
  `internal/qrsvg`, forms bound to the browser like the login form).
- Passkeys (decisions 540-549, [plans/passkeys.md](plans/passkeys.md)):
  `internal/auth/passkeys.go` (`user_webauthn`, `user_webauthn_handles`,
  migration `0190_passkeys.sql`) wraps `go-webauthn/webauthn`;
  `auth.Ceremonies` keeps challenges in memory (5 minutes, single use).
  `MFA.Active` (authenticator app or passkey) is what the policy checks.
  `api.Server.passkeyRP` decides the relying party: the base domain, only
  for `https://<desktop>.<base>` and `https://sso.<base>` with a trusted
  certificate (hostnames active, or the gateway). Desktop endpoints are in
  `handlers_passkeys.go`; the provider's `/login/passkey`,
  `/login/passkey-signin` and `/login/passkey-enroll` use one static script
  (`assets/passkey.js`, CSP `script-src 'self'` on those pages only).
- Passkeys across the cluster (decisions 550-559,
  [plans/cluster-passkeys.md](plans/cluster-passkeys.md)): domain
  accounts' passkeys under the shared base live in the replicated state
  (`cluster/state/passkeys.go`, entries `passkey.*`); `internal/passkeysync`
  (hardyd's `auth.PasskeyCluster`) commits every change and every use
  through the log and keeps this server's copies (`user_webauthn.synced`,
  migration `0200_cluster_passkeys.sql`) mapped by directory anchor
  (`auth.Passkeys.ApplySynced`). Cluster › Servers › Passkeys sets the base
  (`handlers_cluster_passkeys.go`).
- Services without a code step (WebDAV, mail through Dovecot, calendars) go
  through `servicePassword`: a scoped app password always, the account's own
  password only from inside and only without 2FA.
- SMB, Kerberos and LDAP check domain passwords in Samba/winbind
  themselves and are not covered (decision 447). SFTP asks hardyd first
  from sshd's PAM stack (app passwords with the `sftp` scope; own
  passwords at home only; decision 514).
- Recovery: recovery codes, an administrator's reset, `hardyctl reset-2fa`.

### Account requests (decisions 590-594)

- `internal/signup`: `names.go` (usernames: local and domain rules together,
  reserved names, `Skeleton` on top of `internal/lookalike`), `store.go`
  (`signup_requests`, migration `0220_signup.sql`; caps, expiry and
  approve/reject once under `BEGIN IMMEDIATE`), `claims.go`
  (`signup_claims`: a new domain account's chosen password as an Argon2id
  hash until its first sign-in) and `provision.go` (`Provisioner`: steps
  account, groups, home, mailbox, apps, twofactor, email; each recorded,
  idempotent, retryable).
- `api/handlers_signup.go`: public `GET`/`POST /signup` (offered only when
  on, and at home unless allowed from the internet; rate limits by
  `auth.AddrKey`, honeypot and form token, generic `name_unavailable`),
  admin `/signup/settings`, `/signup/requests`, `.../approve|reject|retry`,
  jobs `signup.provision` and `signup.reject` (lock `signup`). The back ends
  are the root ops administrators use (`domain.users`, `domain.user.create`,
  `domain.group.update`, `domain.user.password`), the new
  `files.home.ensure` (`smb.Manager.EnsureHome`), the mail server's account
  sync, the App Store's access lists and `notify.Dispatcher.SendDirect`.
- `auth.SignIn.Claim` lets a turned-off domain account made from a request
  in with the asked-for password (bound to its objectGUID and pwdLastSet)
  and sets it in the domain the first time; `MFA.FactorConfirmed` turns the
  account on once its first second factor is confirmed. `mfa_required` (by
  local user id or objectGUID) makes `MFA.Requirement`/`MustEnroll` treat
  the account like an administrator past the grace period, and
  `MustKeepFactor` keeps its last factor.

## Jobs and events

Long operations run as jobs: queued, persisted in SQLite, run by a worker
pool, cancellable, and serialized per resource when needed (for example one
operation per pool at a time). Progress streams to the browser over the
`/api/v1/events` WebSocket. Jobs interrupted by a restart are marked failed.

## Storage

- `hardyd-priv` owns every disk and ZFS command. Operations that consume
  disks (create, add, attach, replace) re-scan disks themselves and refuse
  anything that is the boot disk, mounted, removable, or in another pool,
  then clear old signatures. They also require `confirmWipe: true`.
  Destroying a pool or dataset requires repeating its exact name.
  The boot pool (`rpool`) can be read but never changed through the API.
- Pools are built from stable `/dev/disk/by-id` paths and mount under `/mnt/<pool>`.
  Defaults: ashift 12, autotrim, lz4, atime off, xattr=sa, POSIX ACLs.
  Optional native encryption uses a per-pool key file in `/var/lib/hardyos/keys`
  so pools unlock at boot (protects disks removed from the server).
- New pools get standard datasets (`system`, `apps`, `users`, `shares`, `vms`),
  a monthly scrub, and daily (keep 14) + weekly (keep 8) snapshots of `users`
  and `shares`. The ARC limit is set once from the hardware profile.
- hardyd checks every minute: due snapshots (with retention) and due
  scrubs (inside the maintenance window, one pool at a time). Pool health,
  device errors, capacity and SMART are the monitor's (see Monitoring and
  alerts).
- Layout recommendations follow the plan: 1 disk stripe, 2-3 mirror, 4-5
  RAIDZ1, 6-11 RAIDZ2, 12+ several RAIDZ2 vdevs (leftovers become spares);
  spare SSDs become a special mirror, then an SLOG (only with power-loss
  protection), then L2ARC (only with 32 GB+ RAM).

## Install and boot

- The ISO is a live system with the marker `/etc/hardyos/live-installer`.
  When it is present, hardyd-priv prints a one-time code on the console
  (`/etc/issue.d`) and registers the `install.*` operations, and hardyd serves
  only the installer API. Installed systems have neither. The code unlocks
  the browser with an in-memory session (cookie `hardyos_installer`); wrong
  codes are rate limited.
- The install runs as a job of fixed steps, each a privileged operation:
  check, partition, pool, copy system, configure, boot loader, finish. A
  failure resets the target so the person can retry.
- Boot disk layout (GPT): 1 MiB BIOS boot, 1 GiB EFI system partition (FAT32),
  the rest a ZFS partition. Two or more disks form a mirrored `rpool`.
- Datasets: `rpool/ROOT/hardyos-<version>` is one boot environment per
  version (mounted at `/`, `org.hardyos:version` property);
  `rpool/hardyos` is `/var/lib/hardyos`, shared by every boot environment
  (database, TLS, `boot.json`).
- The system is copied from the live image (`unsquashfs`), so installing
  needs no network. Live-only packages are purged, the initramfs is rebuilt
  with ZFS support, and the host ID is copied so the pool imports cleanly.
- GRUB never reads ZFS. `internal/boot` copies each boot environment's
  kernel and initramfs to every ESP (`/hardyos/<be>/`) and writes one
  `grub.cfg` with an entry per boot environment (newest five, the pool's
  `bootfs` first, kernel argument `root=ZFS=<dataset>`). GRUB is installed at
  the removable path (`EFI/BOOT/BOOTX64.EFI`, no NVRAM entry needed) and for
  BIOS on x86. `hardyctl boot-sync` runs this after every kernel or
  initramfs update (hooks in `/etc/kernel/*.d` and
  `/etc/initramfs/post-update.d`).
- The first administrator is created in the installer, but only its argon2id
  hash travels to root. It is written as `install-seed.json`; hardyd creates
  the account on first boot (only if no accounts exist) and deletes the file.
- Secure Boot is not supported yet (GRUB is unsigned).

### Boot disk repair

Storage Manager's System pool card manages the boot mirror (hardyd-priv's
`boot.*` operations):

- **Replace** a failed or missing disk: the new disk is wiped, gets a copy of
  a working boot disk's partition table (`sgdisk --replicate`, then new GUIDs),
  a fresh EFI partition, joins the pool with `zpool replace` and gets GRUB and
  the kernels (`boot.Sync` with `InstallGRUB`). `boot.json` and the UEFI boot
  entries are updated. The new disk must be at least as big as the boot disks.
- **Add** a disk the same way with `zpool attach`, to mirror a single boot disk
  or widen the mirror (up to 4).
- **Remove** a dead disk that won't be replaced (`zpool detach`); never the
  last working one.

## Updates and rollback

- A release is a signed update file (`.hupd`): a tar of `manifest.json`
  (version, architecture, the system image's size and SHA-256),
  `manifest.sig` (ed25519 over the manifest) and `rootfs.squashfs` (the same
  image the ISO boots). `make release` builds the ISO and signs the image
  with the release key, which lives only on the release computer
  (`~/.config/hardyos/release.key`). Servers trust the public keys compiled
  in from `daemon/internal/update/keys/` plus `/etc/hardyos/trusted-keys.d/`.
- Installing (Control Panel > Updates: upload or https download) runs as a
  job: hardyd-priv checks the signature before reading the image and the
  hash while extracting, creates `rpool/ROOT/hardyos-<version>`, unpacks the
  image, carries this server's identity and settings over (hostname, host ID,
  network, SSH host keys, machine ID, time zone, pool cache), runs the same
  finishing steps as the installer, adds it to the boot menu and sets GRUB's
  one-time `next_entry`. Nothing changes for the running version.
- Restarting snapshots `rpool/hardyos` first (`@pre-<be>-<time>`).
- First boot of the new version: hardyd-priv starts a 15-minute watchdog;
  hardyd confirms after a minute of being healthy (root helper and database
  answer). Confirming makes the version the pool's `bootfs` (the default),
  clears the one-time choice and keeps the newest three versions.
- If the new version never confirms (kernel panic, hardyd failing, hang),
  the watchdog or a power cycle brings the server back: the one-time choice
  is already used up, so GRUB starts the previous default. hardyd-priv
  (`Type=notify`, ready only after this) then rolls `rpool/hardyos` back to
  the snapshot, removes the failed version and records the result, before
  hardyd opens the database.
- Going back by hand: "Use this version" makes an older version the default
  for the next restart, optionally restoring the settings snapshot taken
  before the running version was installed (applied at boot, before hardyd
  starts).

### Checking for new versions

hardyd checks the latest release of HARDYOS/HARDYOS on GitHub (stable only:
drafts and pre-releases are skipped) a few minutes after starting and then
daily, while the daily check is on (Control Panel > Updates; on by default).
A release is offered when its version sorts after the running one, using
Debian's ordering (`0.1.0~ci2 < 0.1.0 < 0.1.0+3.gabc < 0.1.1`), and it has a
`hardyos-<version>-<arch>.hupd` file. Administrators get one notification
per version. Install downloads that file through the normal download job,
so the signature check is the same as for an uploaded file; nothing installs
by itself. Uploading a file or giving an address still works for manual
updates.

## Network and time

Network settings live in Control Panel > Network and are stored in
`/var/lib/hardyos/network/settings.json` (on the shared dataset, so every
version uses them). hardyd-priv renders them into ifupdown's
`/etc/network/interfaces` (bonds through `ifenslave`, VLANs through `vlan`),
`/etc/resolv.conf`, `/etc/hosts` and `/etc/hostname`. Servers set up before
this existed have their installer-written files imported on first use.

Applying is the one place a settings change can cut the server off, so it has
a safety net:

1. The current files are saved into `pending.json` before anything changes.
2. Interfaces that ifupdown has up are taken down under their old
   definitions, the new files are written, and interfaces come up under the
   new ones. DHCP ports start in the background so an unplugged port doesn't
   hold things up.
3. The change must be confirmed (Keep settings) within 3 minutes, from any
   browser that can still reach the server. Otherwise hardyd-priv restores
   the saved files and restarts the network the same way. A restart while a
   change is waiting counts as not confirmed once the deadline passes.

The desktop shows the keep-or-undo prompt to administrators, so a change of
address can be confirmed right after signing in at the new one.

Date & Time sets the time zone (`/etc/localtime`, `/etc/timezone`) and
chrony (`/etc/chrony/chrony.conf`): automatic time with the Debian pool or
chosen servers, or a clock set by hand. Clock changes can't cut the server
off, so they apply at once. Both files carry over to new versions with
updates; the automatic-time on/off choice is re-applied when hardyd-priv
starts.

## Settings backups

A settings backup (`.hbak`) holds the hardyd database (users, schedules,
settings), network and time settings and the HTTPS certificate. Backups can
also hold secrets (encryption keys for storage, SSH host keys); those are
always password-protected (argon2id and AES-256-GCM) and never kept on a pool.

- **Nightly**: hardyd snapshots its database (`VACUUM INTO`), hardyd-priv adds
  the root-owned files, and the backup is kept on a data pool in
  `<pool>/hardyos-backups` (14 by default), so it survives a reinstall.
- **Download**: a password-protected file, made on request. Downloads and
  restores don't run as jobs, because job parameters are kept and these carry
  a password.
- **Restore**: hardyd checks the file (password, checksums, a database this
  version understands, at least one account), then hardyd-priv unpacks it
  again as root into a root-only staging folder. It's applied at the next
  start, by hardyd-priv before hardyd opens the database and before
  networking starts. Archives can only restore a fixed list of paths; network
  settings that don't work on the machine (different ports) are skipped, so
  restoring onto new hardware can't leave the server unreachable.

## Terminal

The Terminal app is a root shell in the browser, for administrators only. It's
the one deliberate exception to the fixed-operations rule (decision 37): a
person types into it, but no API call can run a command through it.

1. The administrator enters their password again (`POST /terminal/session`,
   rate limited) and gets a one-time ticket that lasts 30 seconds.
2. The browser opens `GET /terminal/ws?ticket=…`. hardyd asks hardyd-priv for
   `terminal.open`, which starts `bash --login` on a new pseudo-terminal in the
   host's mount namespace and passes the terminal's file descriptor back over
   the socket (SCM_RIGHTS). At most 4 run at once.
3. hardyd relays bytes over the WebSocket (binary frames; resize and "closed"
   messages are text frames). It closes the session after 15 minutes without
   typing or 8 hours in total. Every unlock attempt, open and close (with the
   reason and length) goes in the security log.

Control Panel > Security has the on/off switch (`terminal.enabled`, on by
default).

## Domain controller

HardlineOS can run an Active Directory domain (Samba 4) so every family member
has one account for Windows PCs, the NAS's shares and, later, every app. It
is set up from Control Panel > Domain, which asks for the domain name (a
subdomain of a domain the owner has, never `.local`), suggests a free address
for the domain controller and sets the domain Administrator's password.

```
            LAN (192.168.1.0/24)
   ─────────────┬──────────────────────┬───────────
                │ enp1s0 (NAS .105)    │ hdc0 (DC .20, own MAC)
         ┌──────┴─────────┐     ┌──────┴──────────────────────┐
         │ NAS            │     │ netns hardyos-dc            │
         │ hdc-shim       │────▶│ samba (hardyos-dc.service)  │
         │ 169.254.250.1  │     │ /run/samba -> its run dir   │
         └────────────────┘     └─────────────────────────────┘
```

- **Its own address.** The DC lives in the network namespace `hardyos-dc`
  on a macvlan (`hdc0`) of the NAS's LAN port, with a fixed, locally
  administered MAC. Its DNS (port 53), Kerberos and SMB never collide with
  the NAS's own services, and Samba's recommended "DC is not the file server"
  layout holds on one box.
- **The NAS reaching it.** A macvlan can't talk to its parent port, so a
  second macvlan on the host (`hdc-shim`) carries the link-local address
  169.254.250.1 and a route to the DC; the DC has the matching route back.
  The shim never claims the NAS's LAN address, so other devices see exactly
  one answer when they look the NAS up.
- **Its data.** Everything is in `/var/lib/hardyos-dc` (the dataset
  `rpool/hardyos-dc`, shared by all boot environments): Samba's databases,
  the `smb.conf` HardlineOS writes, logs, and the run folder that the unit binds
  over `/run/samba` so the DC's winbind socket is its own.
- **Keeping it running.** hardyd-priv checks every 30 seconds that the
  namespace, `hdc0`, the shim and the service are in place and repairs what
  isn't: a network change that recreates the LAN port, or a crash, heals by
  itself. `GET /domain` reports `responding` only when a DNS query from the
  NAS for the domain's LDAP record gets an answer.
- **Accounts.** Users and groups are managed through `hardyos-dc-admin`, a
  small helper using Samba's Python API that reads its arguments, passwords
  included, from stdin. Creating and deleting the domain are jobs; the
  Administrator password reaches the provision job through a one-time
  in-memory reference, never its stored parameters. Built-in accounts and
  groups can't be deleted, and passwords don't expire by default.

- **More than one DC.** A second HardlineOS server joins the domain from its
  own Domain page (`samba-tool domain join`, run inside its namespace with
  the existing DC as its DNS) and becomes dc2; accounts, groups and DNS
  replicate both ways. Each DC lists its partners from the domain's DNS
  (refreshed every 5 minutes) and uses them in its own `resolv.conf`, after
  itself. Leaving demotes cleanly (roles move to a partner); a DC that's gone
  for good is removed from a survivor, which seizes its roles. Deleting the
  domain is refused while partners exist.
- **Name settings.** Each DC has its own `resolv.conf` and `krb5.conf`
  (the domain mapped to its realm) in its folder, bound over `/etc` by the
  unit and mirrored in `/etc/netns/<namespace>/` for commands run there.
- **The NAS's own DNS.** hardyd-priv keeps the NAS's `resolv.conf` listing
  the domain's DCs first (with a dhclient hook when DNS comes from DHCP),
  and the Domain page tells you what to put in the router's DHCP settings.
- **Backups.** Settings backups include the DC's settings and an offline
  backup of its databases. Restoring at start-up unpacks plain files and
  folders only (no links or escaping paths), puts group policies back,
  removes Samba's backup marker and lets the watcher start the DC. A domain
  already on the server is kept, and a DC that had partners isn't restored
  (it rejoins instead).

The local HardlineOS accounts (Control Panel > Users & Groups) stay alongside
the domain's; the local admin remains the break-glass account. Shares
(Phase 2) use the domain's users and groups, and Authentik (Phase 3) signs
apps in with them.

### Desktop sign-in with domain accounts

When the server has a domain, its accounts sign in to the web desktop too
(`internal/auth` `SignIn`, used by `POST /auth/login`):

- **Names.** `alice`, `HOME\alice` and `alice@home.example.net` all mean
  the domain's alice; `DNS-domain\alice` and `alice@REALM` work as well. A
  local HardlineOS account wins for a bare name, so the break-glass admin can't
  be shadowed by a domain account. A prefix or suffix that isn't this
  server's domain is refused (`unknown_domain`).
- **Password check.** hardyd (not root) asks this server's own DC for a
  ticket-granting ticket with a Kerberos AS exchange (gokrb5, pure Go, TCP,
  no krb5.conf or DNS lookups): the realm and the DC's address come from
  `domain.status`, cached for 30 seconds. hardyd reaches its DC through the
  shim route, inside the host; `SetupNetwork` pins the ARP entries on both
  ends of it (`ip neigh ... nud permanent`), so answers from the LAN can't
  pull that traffic away. Partner DCs are never asked, not even when the
  local one is down: an AS reply only shows that whoever answered knows a
  key for the password typed, which anyone answering for a partner's
  address can make up. If the local DC doesn't accept a connection within
  2 seconds, sign-in answers 503 `domain_unavailable` ("the domain
  controller on this server isn't answering; sign in with a HardlineOS
  account"); the whole check is bounded at 10 seconds. A server without a
  DC of its own (member mode, later) refuses domain sign-in with 503
  `no_local_dc` until a service-ticket check with a machine keytab exists.
  The ticket is thrown away.
- **Answers.** A wrong password and an unknown name give the same
  `bad_credentials` as for local accounts (a bare name not known locally
  also runs a dummy Argon2 check, so timing doesn't tell local from domain).
  A turned-off, locked or expired account, or an expired password, gets its
  own message: the KDC already tells any device on the network that much.
  An unreachable DC or a clock more than 5 minutes off answer 503 and don't
  count as failed guesses. Failed guesses count against the IP and against
  the account under one key for every spelling (`user:home\alice`), with the
  same 5-in-15-minutes lockout as local sign-in.
- **Groups and role.** After the password, hardyd-priv's
  `domain.user_groups {username}` runs `hardyos-dc-admin user.groups`, which
  reads the account's state and its `tokenGroups` (nested groups and the
  primary group included; BUILTIN groups left out) with each group's SID
  (`groupSids`) and the domain's SID (`domainSid`). Turned-off and expired
  accounts are refused. The role goes by SID, never by name (anyone allowed
  to create or rename a group picks its name): members of `<domainSid>-512`
  (Domain Admins) or of the HardyOS Admins group whose objectSid is
  recorded in the domain settings (`adminsGroupSid` in `hardyos-dc.json`,
  so it's in domain backups) are administrators, everyone else is a user.
  A renamed HardyOS Admins keeps working. It isn't created automatically:
  the Domain page's button runs `POST /domain/admins-group` (a job,
  audited), whose root op `domain.admins_group.create` creates the group
  and records its SID. If a group of that name already exists, HardlineOS
  didn't make it: the page shows its members and records it only when an
  administrator adopts it (`adopt: true`); built-in groups are never
  adopted. A DC that joined a domain records the group again the same way.
- **Records.** The first sign-in creates a row in `users` with
  `source = domain`, `username = HOME\alice` and an empty password hash, so
  sessions, jobs and the audit log point at domain users the same way as at
  local ones. The row holds the name, email, role and groups (`HOME\Family`)
  from the domain; sessions record `source` and `principal`. While signed
  in, the groups are looked up again at most every 10 minutes (from the
  request that finds them older); a deleted, turned-off or expired account,
  or a different domain, ends all its sessions. If the domain can't be
  asked, the known groups stay and the lookup is retried a minute later;
  after 30 minutes (3 refresh intervals) without a lookup that worked, the
  account is a user (written to its row) and `/auth/me` says why in
  `roleNote`, until a lookup works again.
- **What a domain account can't do here.** Change its password through
  HardlineOS (`/auth/password` and the admin reset answer `domain_account`,
  pointing to Domain > Users), have its name, email or role edited, be a
  break-glass account, or count as the last administrator. An admin can turn
  it off in HardlineOS (a local switch) or forget it (delete the row). A domain
  admin can open the terminal: the password is checked by Kerberos again.
- **For access checks.** `auth.Identity` (implemented by `*auth.User`)
  gives `IdentitySource()`, `IdentityPrincipal()` (`alice` or `HOME\alice`),
  `IdentityGroups()` and `Matches(kind, name)` for rules of kind `user`,
  `group` or `everyone`, compared case-insensitively. `/auth/me` returns
  `source`, `principal` and `groups`.

### Sign-in provider (OIDC)

hardyd is an OpenID Connect provider for other apps (NetBird first; user
guide: `docs/sign-in.md`), in `internal/oidc`, backed by the same sign-in as
the desktop:

- **Protocol.** zitadel/oidc's `op` package (OpenID Certified) does the
  protocol: discovery, JWKS, authorization code, PKCE, refresh, userinfo,
  introspection, revocation, RP-initiated logout. hardyd implements its
  storage over its own database (migration 0010), the pages and the policy.
  Only the code flow with `response_mode=query`; PKCE S256 is required for
  public clients and the only method accepted from any client; redirect
  URIs match character for character (every client is the `op` package's
  web type, so not even localhost ports vary); an unknown client or
  redirect URI is answered with an error page, never a redirect.
- **Issuer and routing.** `https://sso.<base>` once Remote Access has a base
  domain (`oidc.Names`; until part A's settings exist, the
  `remote.base_domain` setting), else `https://<hostname>/oidc`; an
  administrator may choose one (`oidc.issuer`). `api.Server.ServeHTTP` hands
  every request for the issuer's host (with the `/oidc` prefix when the
  issuer is on the desktop's host) to the provider before anything else, so
  on `sso.<base>` nothing of the desktop answers, and the provider's
  responses carry their own headers (`default-src 'none'` and no scripts,
  `frame-ancestors 'none'`, `no-referrer`). CORS on the token endpoints
  only for origins of registered redirect URIs.
- **Sign-in pages.** Server-rendered (`html/template`), no JavaScript, Plus
  Jakarta Sans embedded. `GET /login?id=` binds the sign-in request to the
  browser that first opens it (a random `__Host-hardyos_oidc_b` cookie, its
  hash on the request); every form carries an HMAC of request and browser,
  and posts must be same-origin; the code is handed out
  (`/authorize/callback`) only to that browser. A post's next step is a
  meta refresh page (browsers apply `form-action` to redirects after a
  post). Passwords go through `auth.SignIn` (`AuthenticateDomain` while
  local accounts are off: a local name is refused unchecked, like a wrong
  password) with the desktop's limiter and keys.
- **Sessions.** A sign-in starts the provider's own browser session
  (`oidc_browser_sessions`, hashed, `__Host-hardyos_sso`, SameSite=Lax,
  12 hours). On the desktop's host the desktop session is reused
  (`peekSession`, no sliding); its SameSite=Strict cookie doesn't come
  along on a cross-site arrival, so the login page reloads itself once
  first. `prompt=none|login|consent` and `max_age` are honoured.
- **Subjects and claims.** A domain account's `sub` is its objectGUID
  (`hardyos-dc-admin user.groups` returns `objectGuid` and `sid`), looked up
  at every interactive sign-in: a different GUID behind the same name
  revokes the old person's grants and consents. Local accounts get a random
  subject. Claims: `name`, `preferred_username`, `email` (`email_verified`;
  the UPN, unverified, without one), `groups` (`NETBIOS\group`) and
  `hardyos_admin`; ID tokens carry them (Dex reads them from there), and
  JWT access tokens carry groups, role and names (NetBird's JWT group sync).
- **Tokens.** Codes are single-use for 60 seconds; a used code's row stays
  10 minutes so a replay revokes what it gave. Each exchange makes a grant;
  access tokens (JWT, 15 minutes, `jti` recorded) and refresh tokens
  (hashed, rotated on every use, 14 days idle, 30 days per grant) belong to
  it. A refresh token used twice revokes the grant. Refresh, userinfo and
  introspection load the account again (`LoadUser`: turned off, gone from
  the domain, groups refreshed every 10 minutes) and check the client's
  groups and the local-accounts setting; a failure revokes the grant.
  Password changes, resets and turning an account off end its provider
  sessions and grants (`Provider.EndUser`).
- **Clients.** `oidc_clients`: confidential (secret of 256 random bits,
  stored as SHA-256, shown once) or public; first-party clients skip the
  consent screen, others ask once per person (`oidc_consents`). Presets for
  NetBird (embedded IdP connector) and NetBird as the only IdP (dashboard,
  CLI and reverse proxy callback). `Clients.Ensure(ctx, key, name,
  redirectURIs, groups)` keeps a client for another part of HardlineOS (Remote
  Access): created once with a secret it returns then, updated in place
  later, read-only in Control Panel; `EnsuredSecret` and `Forget` complete it.
- **Keys.** RS256 (2048-bit). States `next` (published a day ahead),
  `active` (signs, 30 days), `retired` (published 2 more days). The private
  key is PKCS#8 sealed with AES-256-GCM (`internal/secretbox`, AAD = the
  key's row) under a key hardyd-priv derives per purpose
  (`secrets.key {purpose}`: HMAC-SHA256 of a root-only 32-byte master key,
  `/var/lib/hardyos/keys/_hardyd-secrets.key`, made on first use through
  `rootfile` like the pool keys: the folder must be root's own and the key
  is created and read without following links, decision 131). The
  master key is in the keys folder, so only password-protected backups with
  keys carry it; restored without it, the keys can't be opened, are retired
  at once and replaced (audited `oidc.keys.replace`).

## Shared folders

Folders on the data pools for the family's files and for apps (user and
developer notes in [shares.md](shares.md)).

- **Storage.** Each shared folder is a dataset `<pool>/shares/<id>`,
  mounted at `/mnt/<pool>/shares/<id>`. Its settings are `org.hardyos:*`
  user properties on the dataset (`share=1`, `name`, `description`,
  `access`, `apps`, `recycle`, `guest`) and its quota is the ZFS `quota`,
  so they move with the pool. Datasets get `acltype=posixacl`, `xattr=sa`,
  `devices=off` and `setuid=off`.
- **What a pool says isn't trusted.** A pool can come from anywhere, so
  `shares.Manager.List` reads it defensively (decision 105): `zfs list -Hp`
  rows are accepted only when they line up exactly with `zfs list -H -o
  name` (one row per dataset, one field per property, each dataset once),
  which a tab or line break in a user property breaks; otherwise each
  `<pool>/shares/<id>` is read alone with `zfs get -Hp -o property,value`
  (exactly one line per property). Every value is checked again like
  input (`CleanName`, the description rules, `CleanRules`, app grants,
  `CheckServices`; invalid ones are logged once and replaced by the id, no
  description, administrators only, no apps, the default services). The
  folder's path is used for root work only when `/proc/self/mountinfo`
  says the visible mount there is a ZFS mount of that very dataset's root;
  its device is kept in `Share.RootDev` (never sent to hardyd), and every
  root-side user opens the folder with `shares.OpenRoot` (`openat2` from
  `/` with `RESOLVE_NO_SYMLINKS`, must be on that device): the ACL walkers,
  the people root, app, NFS and hardyos-files grants (checked right before
  `setfacl`), smb.conf, the recycle bin and its cleaner, and the file
  workers' roots. NFS exports go by `Mounted`, which is false for an
  unverified folder.
- **Root side.** `internal/shares` (in hardyd-priv) behind the ops
  `shares.list/create/update/delete/starter/folders`. The apps engine uses
  the same Manager in-process through `apps.ShareResolver`: `Resolve` gives
  the real path of a share or a subfolder (never outside it), `GrantApp` and
  `RevokeApp` add or remove the app user's ACL entries (the share root at
  once with setfacl, everything below in a background walk that never
  follows links and never enters `.recycle` or `.zfs` at the top) and
  record them in `org.hardyos:apps`.
- **API.** `GET /shares` and `GET /shares/{id}` for everyone signed in
  (family members don't see access rules, apps or pools); admins create,
  change and delete through jobs (`shares.create`, `shares.update`,
  `shares.delete`, `shares.starter`, run one at a time and audited) and
  browse subfolders with `GET /shares/{id}/folders`.
- **Control Panel › Shared Folders.** The list with usage and quota, the
  create/edit dialog (pool, name, quota, recycle bin, guest, who can use
  it), delete with the name typed, and the starter set when there are none.
- **Later.** File sharing (SMB, NFS, Time Machine, SFTP/WebDAV) publishes
  these same datasets and enforces the access rules; home folders arrive
  with it.

## Shared folder snapshots and NFS

File sharing part B ([plans/file-sharing.md](plans/file-sharing.md)
section 2; user notes in [shares.md](shares.md)).

- **Automatic snapshots.** `internal/snapshots` runs inside hardyd-priv
  (`Manager.Run`, wired in `cmd/hardyd-priv/main.go`): a tick at start and a
  couple of seconds after every minute, in UTC. For every mounted shared
  folder and every kind kept by `services.snapshots` it takes the snapshot
  of the kind's current slot (hourly at :00, daily 00:00, weekly Monday
  00:00, monthly the 1st 00:00) if it's missing, named
  `<dataset>@hardyos-auto-<kind>_<YYYY-MM-DD-HHMM>` after the slot, all kinds
  due together in one `zfs snapshot` (one transaction group). Then each
  kind is pruned to its count by slot time, oldest first. Only labels that
  parse exactly as an automatic snapshot of a real slot are ever pruned:
  manual snapshots, app snapshots and anything else are never touched.
  Missed slots are not back-filled; a server that was off gets one
  snapshot per kind for the newest slot. A per-dataset memory of the plan
  last carried out (slots and counts) makes an idle minute one `zfs list`
  of the shares; folders that are unmounted (locked or exported pools) are
  skipped, a folder deleted mid-tick only logs, failures are retried next
  minute.
- **Manual snapshots.** Root ops `snapshots.list {share}`,
  `snapshots.create {share, name}` (name checked, `hardyos-auto-` refused,
  marked `org.hardyos:snapshot=manual`), `snapshots.delete {share,
  snapshot, confirm}` (confirm = the name; `zfs destroy` of that one
  snapshot, never `-r`). API `GET /shares/{id}/snapshots` for admins and
  anyone the folder's rules let in (a matching `none` rule wins; 404
  otherwise); `POST /shares/{id}/snapshots` and
  `DELETE /shares/{id}/snapshots/{snapshot}` are admin jobs
  (`snapshots.create`, `snapshots.delete`, on the shares lock), audited as
  `shares.snapshot.create` / `shares.snapshot.delete`. Restoring files is
  the File Manager's (part C), read-only from `.zfs/snapshot/<name>`.
- **NFS.** `internal/nfs` (hardyd-priv) renders
  `/etc/exports.d/hardyos.exports` from every mounted folder with NFS on:
  one line per folder, clients most specific first (addresses, then
  networks by prefix length), `rw`/`ro` per client plus
  `sync,no_subtree_check,all_squash,anonuid=<uid>,anongid=<uid>,sec=sys,insecure`.
  The uid is the folder's own NFS identity from 31000-31999 in
  `org.hardyos:nfs-uid` (allocated lowest free when NFS is first turned on,
  kept while the dataset exists, clashes from imported pools resolved in
  favour of folders with NFS on). It gets `r-X` or `rwX` (write if any
  client writes) as access and default ACL entries through the shares
  walker (`shares.GrantNFS` / `RevokeNFS`, root at once, below in the
  background), before the folder is exported. Clients are re-validated with
  `shares.CheckServices`, paths must be plain absolute names, and the whole
  file is checked again (`nfs.Validate`) before an atomic write; then
  `exportfs -ra`, and if that fails the previous file is put back.
  `nfs-server.service` is enabled and started (`--no-block`) while
  anything is exported and disabled and stopped when nothing is.
- **Staying in sync.** `priv.RegisterShares` takes `ShareHook`s:
  `RegisterNFS` returns one whose `BeforeDelete` withdraws the folder's
  export (a file system nfsd holds can't be unmounted) and whose `Changed`
  re-syncs after every create, update, delete and starter set. `Watch`
  also syncs at start and every 2 minutes (pools imported or unlocked
  later). Ops `nfs.status` and `nfs.apply`; API `GET /shares/{id}/nfs`
  (admin: path, uid, server running, last problem).
- **Web.** The shared folder dialog's `ShareSnapshotsSection.tsx`
  (retention counts, list, take now, delete with confirmation) and
  `ShareNFSSection.tsx` (on/off, clients with read/write, the mount
  commands for Linux, fstab and macOS). Each saves only its part of
  `services`, re-reading the folder first (`shareServices.ts`).
- **Tests.** Unit tests with `sysexec.Fake` (slots across hour, day, week,
  month and year boundaries, UTC only; pruning; idempotent ticks;
  catch-up; exports rendering including IPv6; uid allocation).
  `TestZFSIntegrationSnapshots` runs the scheduler on a file-backed pool in
  CI's ZFS job; `TestNFSIntegration` (CI's "NFS (loopback)" job,
  `HARDYOS_NFS_INTEGRATION=1`) mounts real exports over 127.0.0.1 with
  NFSv3 and v4.

## SMB file server

File sharing part A ([plans/file-sharing.md](plans/file-sharing.md)
section 1; user guide in [file-sharing.md](file-sharing.md)).

```
   Windows / Mac ──SMB 445──► smbd (host) ──► /mnt/<pool>/shares/<id>   POSIX ACLs per rule
                                 │ winbindd (host): HOME\alice → uid 101103 (rid)
                                 ▼
                     hdc-shim ──► DC (netns hardyos-dc, its own Samba)
```

- **Two Samba instances.** The DC's Samba stays in its namespace with its
  own config and `/run/samba` (Domain controller). The host runs Debian's
  `smbd.service` and `winbind.service` as a **member server** of the
  domain; they're unmasked in the image but stay disabled until the join,
  nmbd is masked (no NetBIOS). `internal/smb` (in hardyd-priv) owns
  `/etc/samba/smb.conf`, `/etc/krb5.conf` (the realm, its DCs as KDCs) and
  the winbind entries in `/etc/nsswitch.conf`. Samba's own databases
  (machine account, ID map) and the keytab live in `/var/lib/hardyos-files`,
  the dataset `rpool/hardyos-files` shared by every boot environment, with
  `settings.json` (SMB on/off, home folders) and `state.json` (membership,
  which shares' trees have their permissions).
- **Joining.** `files.join` writes the config, then runs `net ads join`
  with `PASSWD_FD=0` and the password on stdin (sysexec's `RunEnv`), never
  on argv. For this server's own domain it uses the DC's details
  (`domain.Manager.Load`: NetBIOS name, DCs with this one first as
  `password server`, the HardyOS Admins SID); for another domain it asks a
  DC found through DNS for the short name (`net ads lookup`). The
  server registers its LAN addresses in the domain's DNS. The provision
  and DC-join jobs in hardyd call `files.join` with the same password at
  their end (a failure only leaves a note in the job), and deleting the
  domain calls `files.leave` without a password. `files.leave {confirm}`
  deletes the computer account when given the password, then disables the
  units and wipes the machine secrets and ID map here.
- **ID mapping.** `* : tdb 3000-7999`, `<NETBIOS> : rid 100000-999999`, so
  `HOME\alice` (RID 1103) is uid 101103 on every HardlineOS server, clear of
  local users, app UIDs (30000-30999), NFS (31000-31999) and hardyos-files
  (29999). `winbind use default domain = no`; template shell nologin.
- **Shares.** One `[<Name>]` per shared folder with SMB on, mounted:
  `vfs objects = catia fruit streams_xattr [shadow_copy2] acl_xattr
  [recycle]`, `read only = yes` plus `valid users` / `read list` /
  `write list` / `invalid users` from the rules (Everyone =
  `@HOME\Domain Users`; `@HOME\Domain Admins` and the HardyOS Admins SID
  always in the write list), `inherit acls`, `map acl inherit`,
  `access based share enum`, guest (`guest ok`, `nobody` read-only) when
  the folder's guest flag is on, `.recycle` hidden, `.hardyos*` vetoed.
  Generated configs are checked with `testparm` before they replace the
  old one; a changed `[global]` restarts winbind and smbd, a changed share
  list reloads smbd.
- **Permissions on disk.** The same rules become POSIX ACL entries
  (`shares.PeopleACL`: users and groups resolved through winbind with
  `getent`; write rwX, read r-X, a user with no access ---, `u:nobody:r-X`
  for guests, Domain Admins rwX) on the share root at once
  (`shares.SetPeopleRoot`, "other" cleared) and everything below in a
  background walk (`shares.ApplyPeopleTree`, the app grants' no-follow fd
  walker). Only entries in the domain and Samba ID ranges and the guest's
  are file sharing's; app, NFS and file-manager entries are kept. A walk
  runs again only when the entries changed (hash in `state.json`) or the
  root's ACL differs. If Domain Admins can't be looked up (winbind down),
  nothing is changed.
- **Previous Versions.** `shadow_copy2` with `shadow:snapdir =
  .zfs/snapshot`, `shadow:mountpoint` = the folder,
  `shadow:snapprefix = ^hardyos-auto-\(hourly\|daily\|weekly\|monthly\)$`
  (a basic regex, as Samba compiles it), `shadow:delimiter = _`,
  `shadow:format = _%Y-%m-%d-%H%M`, UTC: part B's automatic snapshots.
- **Recycle bin.** `vfs_recycle` into `.recycle/<netbios>.%U` (the same
  bin names as the File Manager's, decision 106; folders and versions
  kept, access time set on delete, bins and their folders made 0700); off
  on Time Machine folders. Every apply makes sure `.recycle` is root's,
  1777 and without ACL entries (fixed through an `O_NOFOLLOW` descriptor; a
  link, a file or another file system there is refused) and looks at every
  bin named after an account: one that isn't a folder owned by that
  account (anyone can make folders in `.recycle`) is renamed to
  `.hardyos-quarantine-<time>-<name>` and locked (root's, 0700), one that
  is the owner's but open to others is closed up (0700, no ACLs). Once a
  day hardyd-priv removes what has been there 30 days, through fds opened
  with `O_NOFOLLOW` and `unlinkat`, staying on the folder's file system;
  a folder is only entered when the descriptor opened is the inode it
  looked at, with its times read again from the descriptor. The people
  walker never enters `.recycle` or `.zfs` at the top.
- **Name lookups** go through `rangeChecked`: an ID winbind (or anything
  else in NSS) gives outside the idmap ranges (3000-7999, 100000-999999)
  makes the name unknown, so it never reaches an ACL entry or a chown.
  The homes dataset's mount is verified like a shared folder's before its
  mode is set.
- **Time Machine and Avahi.** Folders with Time Machine get
  `fruit:time machine` (+ `max size`); `fruit:metadata = stream`,
  `fruit:model = MacSamba` are global. hardyd-priv writes
  `/etc/avahi/services/hardyos-smb.service` (`_smb._tcp`, `_device-info`,
  `_adisk._tcp` with one `dkN` record per Time Machine folder) while smbd
  serves; Samba's own mDNS registration is off.
- **Home folders.** With File Services › Home folders on, hardyd-priv
  makes `<pool>/homes` (posixacl, devices/setuid off, mode 0711) and one
  dataset `<pool>/homes/<netbios>.<user>` (lower case, owner the user and
  Domain Users, 0700, the default quota) for every turned-on account (an
  LDAP search with the machine account), when turned on and every 10
  minutes; it never removes one. `[homes]` has no path: winbind's
  `template homedir = <mount>/<netbios>.%U` gives it, so no script runs
  as root on connect.
- **Staying in step.** `priv.RegisterFiles` returns a `ShareHook`:
  `Changed` runs `files.apply` after every shared folder change (even a
  failed one), `BeforeDelete` takes the folder out of smb.conf, stops its
  walk and has smbd close it (`smbcontrol close-share`) so its dataset
  isn't busy. `smb.Manager.Watch` applies again every 10 minutes (new
  accounts' homes, a DC that moved) and empties old recycle-bin files
  daily.
- **Ops and API.** Root ops `files.status`, `files.join`, `files.leave`,
  `files.settings`, `files.apply` (`priv/files_ops.go`). API
  `GET /files` (everyone signed in; settings and problems for admins),
  `POST /files/join`, `POST /files/leave` (`confirm: true`),
  `PATCH /files/settings`, all three jobs (lock `files`), audited, with
  passwords only in the job secret box.
- **Web.** Control Panel › File Services (`FileServices.tsx`: join,
  status, SMB on/off, home folders, leave, how to connect from Windows,
  Mac, Linux and Time Machine) and the shared folder dialog's SMB section
  (`ShareSMBSection.tsx`: SMB, Previous Versions, Time Machine and its
  size, the folder's addresses).
- **Tests.** Unit tests with `sysexec.Fake` (golden `smb.conf` with
  tricky names, rule mapping, the password never on argv, homes, recycle
  cleanup that never follows links); `TestPeopleACL` runs the walker on
  the machine's file system; `TestSMBMemberIntegration` (CI's Samba job,
  `HARDYOS_DC_INTEGRATION=1`, root) creates a DC, joins the host's Samba
  to it from a temporary folder on port 4455 and checks read, write, no
  access, guest, the recycle bin and Previous Versions with smbclient.

## Apps

One-click Docker apps install from `.hardyapp` packages (format in
[apps.md](apps.md)). The pieces:

- **Packages.** `internal/apps` reads and checks packages and the Compose
  policy. The catalog ships in `hardyos-core` at `/usr/share/hardyos/apps`
  (built from `apps/catalog/` by `make build-apps`); uploads are kept by
  hash in `/var/lib/hardyos/app-packages`. `internal/appstore` is hardyd's
  view of both.
- **Running.** `hardyd-priv` owns Docker: `apps.prepare` creates the app's
  dataset and files and checks the resolved Compose file, `apps.pull` gets
  one image (with retries, falling back to a copy already on the server),
  `apps.up`, `apps.stop`, `apps.logs` and `apps.remove` do what they say.
  Docker's data-root is `<pool>/docker`; its config is in
  `/var/lib/hardyos/apps/engine.json` (root-written). Docker is disabled at
  boot and started by hardyd-priv once that pool is mounted.
- **Apps engine (App Store v2).** Each app has its own user ID
  (30000-30999, in its `state.json` on the pool, kept with kept data) and a
  source (`catalog`, `upload`, `imported`, `custom`) that hardyd-priv
  derives from the package bytes (catalog only if they match a package in
  `/usr/share/hardyos/apps`; decision 75); untrusted sources need
  per-app grants for host network, GPU, devices and extra capabilities.
  Shared folders reach apps through `apps.ShareResolver` (implemented by
  `internal/shares`, wired in hardyd-priv's main): `Resolve` gives the
  share root for `${HARDY_SHARE_<NAME>}` (apps never get subfolders),
  `GrantApp`/`RevokeApp` set the app user's ACLs. The policy allows binds
  in the data folder or of a chosen share's root (read grants forced
  read-only), never one bind source inside another (decision 76), and is
  re-checked against freshly resolved shares before every start. Folders
  in an app's data are created with fd-relative calls that never follow
  links. A rollback never brings back grants or shares removed since
  (decision 77). Limits are a systemd slice per app in
  `/run/systemd/system` plus `cgroup_parent` injected after the check; GPU
  devices and NVIDIA reservations are fitted to the hardware found at
  install. `apps.reconfigure`, `apps.config`, `apps.snapshot`,
  `apps.snapshots` and `apps.rollback` change, show, snapshot and roll back
  an installed app (code in `internal/apps/access.go`, `resources.go`,
  `lifecycle.go`).
- **API.** `GET /apps` (everyone: installed apps to open; admins also see
  containers, updates and kept data), `GET /apps/catalog`,
  `POST /apps/packages`, `POST /apps/plan`, and jobs for install, update
  and remove. Start, stop and restart are quick synchronous calls, audited.
- **App Store window.** My apps (open, start, stop, logs, update, remove)
  and Discover (the catalog and the install dialog: permissions in plain
  words, ports, settings, and the pool the first time).

### App Store API, catalogs and app windows (App Store v2)

hardyd's side of the App Store v2 (plan: `docs/plans/app-store-v2.md`
section 3; decisions 65-69, security review 80-82):

- **Records in hardyd's database** (migration `0005_apps_web.sql`, so
  settings backups carry them): `app_access` (who may use each app; no rows
  = everyone), `app_catalogs` (imported catalogs with their last good
  index) and `app_proxy_ports` (each app's window port). `internal/appstore`
  owns them next to the package store.
- **Access.** `GET /apps` shows non-admins only the apps they may use;
  `POST /apps/{id}/open` and the window proxy check the same list.
  Principals are HardlineOS users, `NETBIOS\user`, `NETBIOS\group` and
  everyone; a signed-in person's principal and groups come from
  `api.AppPrincipals` / the account's `auth.Identity` methods (domain
  sign-in), else the HardlineOS username.
- **Jobs.** `apps.install` and `apps.update` call `apps.prepare` with the
  package's source (catalog, upload, imported + catalog name, custom),
  shares, grants and limits; `apps.update` takes `apps.snapshot
  reason=update` first and, if a later step fails, ends with
  `result.snapshot`. `apps.reconfigure` runs `apps.reconfigure` then
  `apps.up`; `apps.rollback` runs `apps.rollback`. Passwords reach jobs
  through the in-memory secret box. Grants come only from an admin's
  request, are checked against what the package asks for, and are audited
  one by one (`apps.grant`, `apps.grant.remove`).
- **Imported catalogs.** hardyd fetches `index.json` (https only, 30 s, at
  most 1 MB, redirects only to https) and packages (at most 512 KB) itself;
  a package is used only if its SHA-256 matches the index and it is the app
  and version the index names. Packages are cached in
  `/var/lib/hardyos/app-imports`. hardyd-priv never touches the network for
  them.
- **Custom apps.** `POST /apps/custom` packs a manifest, the pasted
  Compose file and a generated icon into a `.hardyapp` (source `custom`,
  stored like an upload) and answers with an install plan.
- **Window proxy** (`api/appproxy.go`). For every installed app with a web
  page hardyd listens on its own port (44300-44399, `ports.AppProxy`, kept in
  the database; a recorded port outside it is reassigned when the proxy
  starts, decision 510) with
  the desktop's certificate and reverse-proxies to `127.0.0.1:<web port>`,
  WebSockets included. `X-Frame-Options` and `frame-ancestors` from the app
  are removed and replaced with `frame-ancestors` for the desktop's origin;
  the desktop's own CSP allows `frame-src` on its host's ports. Proxies
  listen on the desktop's own listen host. Ports don't isolate apps
  (cookies are per host, and SameSite counts every port of a host as one
  site), so until per-app subdomains replace them (with the reverse proxy)
  the proxy does (decisions 80-81): app cookies are renamed
  `a_<app id>_<name>` on the way out (no `Domain`, `hardyos_*` dropped) and
  only that app's are forwarded, prefix removed; changes and WebSockets from
  another Origin and same-site non-navigations (`Sec-Fetch-*`) are refused.
  Sign-in: `POST /apps/{id}/open` mints a single-use token (one minute)
  bound to the person, the app and their desktop session; the proxy accepts
  it only for an iframe or document load (same-site or none) in a browser
  that sends that same desktop session cookie, and swaps it for an
  HttpOnly, SameSite=Strict cookie named for that app; every later request
  needs the matching desktop cookie too. At most every 30 seconds per
  request, and on a 30-second sweep, the proxy checks the desktop session
  with `peekSession` (no idle-timeout slide), the account through
  `sessionUser` (the same domain refresh as the desktop's own requests) and
  the access list. Hijacked connections (WebSockets) are tracked per
  session and closed when a check fails, on sign-out, access change,
  account disable or password reset, on stop, and when an app job
  (install, update, remove, reconfigure, rollback) finishes: the proxy
  watches job events and then drops that app's listener, tokens and
  sessions before reconciling. A 20-second reconcile loop also starts
  proxies for new apps and stops them for removed ones.
- **Provenance** (decision 82). `app_origins` (migration
  `0006_apps_web_sec.sql`) records each install's source and, for imported
  apps, the catalog's id; an imported package ref carries `catalogId` and
  that catalog must list the sha. Installing or updating an id from another
  source or catalog needs `replaceSource`. Custom-built packages live in
  their own folder (`app-packages/custom`), apart from uploads. Catalog
  fetches go through a dialer guard (`appstore/netguard.go`) that refuses
  local addresses unless the catalog has `local_network` set.
- **Web.** `apps/store/`: the stepped install dialog (settings, shared
  folders, permissions, who can use it, limits under Advanced), the app
  details view (overview, settings, access, snapshots, logs), Catalogs,
  Create an app, and `AppFrame` (an installed app as a desktop window, id
  `os.hardy.appwindow:<app id>`).

## File access as the person

The File Manager, share links and (later) WebDAV read and write files in
shared folders through one interface, `files.Access` (plus `files.Extended`
for chunked uploads, copies with progress and permanent deletes;
`files.Service` is both). hardyd's implementation, `files.Client`, calls the
`files.*` operations of hardyd-priv; neither daemon ever touches a person's
files as itself (decisions 92-95).

```
browser ── /api/v1/files/* ──▶ hardyd (files.Client) ── files.open … ──▶ hardyd-priv
                                   ▲  fd (SCM_RIGHTS)                        │ fork+exec, already the person
                                   └─────────────── fd ◀── worker: "hardyd-priv fileworker"
                                                           openat2 beneath the share root
```

- **Who.** hardyd looks the person up again on every call (`files.UserLookup`:
  disabled or deleted accounts stop working, domain groups as of the last
  refresh, the current role). Domain accounts act as their own Linux user:
  hardyd-priv asks NSS (winbind) through `/usr/lib/hardyos/hardyos-nss`, a
  tiny cgo helper that only calls `getpwnam_r` and `getgrouplist` (the
  rest of hardyd-priv is built without cgo, and Go's pure lookup never
  reaches winbind). Only IDs in winbind's ranges (3000-7999,
  100000-999999) are accepted; other groups (root, disk, ...) are dropped.
  HardlineOS administrators (local accounts) act as the `hardyos-files` system
  user (UID 29999, made by the package's postinst), which hardyd-priv gives
  `rwX` on every shared folder with the same no-follow ACL walker as app
  grants (at start-up, every 10 minutes and before an administrator's
  folders are listed). Family members with HardlineOS accounts get no files.
  Root is never acted as. A person's home folder is only looked for on the
  pool File Services keeps homes on, as `<pool>/homes/<netbios>.<user>`
  whose `org.hardyos:home` (set when hardyd-priv made it) names that very
  account, mounted (verified in the mount table) where it says.
- **Accountability.** hardyd-priv logs every `files.*` operation with the
  principal, Local and Admin as hardyd sent them, the uid/gid it ran as,
  the folder and path(s), and the outcome (`file operation`), and every
  refusal before an identity was found (`file operation refused`). See
  "Trusting hardyd" below for what this does and doesn't protect.
- **How many at once.** At most 32 workers run at once and 8 for one
  principal (`MaxWorkers`, `MaxWorkersPerPerson`); more wait for a slot
  until their request's context ends, so a flood of requests can't fork the
  server to death or starve everyone else.
- **The folder's rules** are checked first (`fileworker.Level`: a `none`
  rule beats everything, otherwise the highest matching level; no match =
  no access; administrators may use every folder). Read-only folders refuse
  every change before a worker starts. Then the disk's permissions decide,
  because the worker *is* the person.
- **Workers.** For each operation hardyd-priv opens the share root
  (`O_PATH`, with `shares.OpenRoot`: only a folder whose mount was
  verified, reached without following any link and on that mount's
  device), and starts `hardyd-priv fileworker` with the person's
  credentials set between fork and exec (`setgroups`, `setgid`, `setuid`),
  so not one instruction runs as root. The worker refuses to run as root or
  with any capability, sets `PR_SET_NO_NEW_PRIVS` (all threads) and
  `PR_SET_DUMPABLE 0`, reads one JSON request on stdin (fd 3: a socket back,
  fd 4+: the roots) and writes one JSON answer. Every path is resolved with
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
  from the root's descriptor; changes use the `*at` calls on the parent's
  descriptor (`renameat2(RENAME_NOREPLACE)`, `mkdirat`, `unlinkat`), and
  recursive deletes walk by descriptor. Links, devices, pipes and sockets
  are never listed or opened; `..`, `.recycle`, `.zfs` and `.hardyos*` are
  refused in paths. An upload's own temporary name (`.hardyos-upload-<hex>`)
  may only end the path of create and openwrite, a rename's source and a
  permanent delete (`fileworker.OpPath`), never a rename's destination. A
  worker costs about 10 ms.
- **Files, not bytes.** `files.open`, `files.create` and `files.openwrite`
  hand the open file to hardyd over SCM_RIGHTS (worker → hardyd-priv →
  hardyd); hardyd streams it (`http.ServeContent`: Range, If-Range), writes
  upload chunks into it, or copies between two of them (`copy_file_range`,
  so ZFS can clone blocks). No file content goes through JSON. Before
  passing it on, hardyd-priv checks the descriptor: a regular file, opened
  read only for open and write only for create/openwrite (`F_GETFL`, never
  `O_PATH`), on the folder's own device unless it's an older version.
- **Recycle bin.** Deleting in a folder with the recycle bin on moves the
  item to `.recycle/<bin>/<its folders>/`; a name already there gets
  " (deleted <date time>)". Bins are named so a name can only be one
  account's (decision 106): `<netbios>.<user>` in lower case for domain
  accounts (as in SMB's `recycle:repository`), `hardyos-files` for
  administrators (a domain bin always has a dot, so it can never be that).
  Before a recycled delete hardyd-priv makes sure `.recycle` is root's,
  1777 and without ACL entries (`shares.EnsureRecycle`, through an
  `O_NOFOLLOW` descriptor; a link or file there is refused). The worker
  then makes or opens the person's bin and checks it on the descriptor: a
  folder owned by the person (someone else's is refused with a clear
  error: "delete permanently instead") with no group, other or ACL access
  (its own, if too open, is closed up first). The ACL walkers (people,
  apps, NFS, hardyos-files) never enter `.recycle` or `.zfs` at the top,
  so bins stay owner-only: administrators don't get into other people's
  bins (a root shell can).
- **Older versions** come from `.zfs/snapshot/hardyos-auto-<kind>_<UTC
  time>/…` (contract section 2), read only. A file's versions leave out
  copies equal to the current file or to the next newer version. Restore
  copies the version back to its path, or to "name (restored
  2026-10-24).ext" when the name is taken.
- **Uploads** go to `.hardyos-upload-<id>` next to the target, chunk by
  chunk at the offset the server has, and are renamed into place (never
  over a folder; over a file only with `overwrite`). Abandoned ones are
  dropped after a day by hardyd and removed after two days when their
  folder is listed.
- **API** (`handlers_files.go`, `/api/v1/files/*`): shares, list, stat,
  download (file with Range, or a streamed zip for folders and several
  items; previews only for safe types, under `sandbox` CSP), upload
  (start / chunk / status / cancel), mkdir, rename, move, copy, delete,
  snapshots, restore. Small copies, moves and deletes answer at once;
  more than five items, folders and big files run as jobs with progress
  (`files.copy`, `files.move`, `files.delete`, `files.restore`). Deletes,
  restores, uploads, renames, moves and job-run copies are audited.
- **Code.** Root side `internal/fileworker` (`server.go`: identity, rules,
  roots; `spawn_linux.go`: starting workers, receiving descriptors;
  `worker_linux.go`: the operations), operations in
  `priv/fileworker_ops.go`, the NSS helper in `cmd/hardyos-nss`, the
  hardyos-files grant in `shares/filesuser_linux.go`; hardyd side
  `internal/files` (`client.go`, `copy.go`). Tests run real workers (the
  test binary re-runs itself as the worker): as root they create files owned
  by made-up users and check each can do exactly what its user can; without
  root they run as the test's own user.

### Trusting hardyd (and what comes next)

hardyd is unprivileged and treated as possibly compromised, yet today the
`Who` of a `files.*` call (principal, Local, Admin, groups) is hardyd's
word: hardyd-priv works out the Linux identity from it and never runs as
root for the person, but a compromised hardyd could still claim to be any
domain account, or a HardlineOS administrator (and so hardyos-files). What
holds today: no operation ever runs as root or outside a verified shared
folder or home, the folder rules and disk permissions still apply to the
identity claimed, workers are capped, and every operation is logged with
the principal and resulting uid by hardyd-priv, which hardyd can't edit.

The planned fix is a **root-issued session attestation** (not built yet):

- Sign-in is checked on the root side: hardyd-priv (not hardyd) verifies
  the password or the SSO/Kerberos assertion and the account's state
  (enabled, role, domain groups from winbind), so hardyd never decides who
  someone is.
- hardyd-priv then issues a short-lived token binding the session id, the
  principal, Local/Admin, the groups and an expiry, MACed with a key only
  hardyd-priv holds (`/run/hardyos/priv`, root 0700, new at every boot);
  hardyd keeps it with the session and sends it with each `files.*` call
  instead of a bare `Who`.
- hardyd-priv verifies the MAC and the expiry, re-checks that the account
  is still enabled (cached for a minute), and acts only as the attested
  identity; sign-out and expiry revoke it (a revocation list in
  hardyd-priv). Share links would carry a creator attestation renewed while
  the creator still signs in, so a link can't outlive its creator's
  access even if hardyd's database is changed.

Without the root-side sign-in check an attestation would only launder
hardyd's claim, so both parts come together.

## File Manager and share links

The web desktop's File Manager and web share links (part D of
[plans/file-sharing.md](plans/file-sharing.md); user notes in
[file-sharing.md](file-sharing.md#file-manager)).

- **File Manager** (`web/apps/shell/src/apps/files/`). A desktop app over
  the files API (`/files/shares`, `/files/list`, `/files/download`,
  `/files/upload`, `/files/mkdir|rename|move|copy|delete`,
  `/files/snapshots`, `/files/restore`; part C), so every read and write
  happens as the signed-in person. Uploads are chunked (8 MiB PUTs at an
  offset after `POST /files/upload`, three files at a time, a failed chunk
  retried three times from what the server has, cancel = `DELETE`); they
  never overwrite (a taken name gets " (2)"). Downloads, previews
  (`inline=1`) and older versions (`snapshot=`) are plain links to
  `/files/download`, so the browser streams them and seeks with Range.
  Moves, copies and deletes accept an immediate answer or a job and follow
  the job. The layout switches on container queries (the window's width,
  not the screen's).
- **Share links** (`internal/sharelinks`, API in
  `api/handlers_sharelinks.go`). Table `share_links` (migration 0007):
  SHA-256 of a 32-byte random token (the token is returned once), share,
  path, folder or file, creator's user id and principal, created and
  expires (default 7 days, 1-90), argon2id password hash (the account
  hasher), uploads (folders only), download limit and count, revoked.
  Making one needs `files.Access.Stat(...).Writable` as the person, or an
  admin; revoking needs the creator or an admin; `GET /sharelinks?scope=all`
  is admin only. Audited: `sharelink.create`, `.revoke`, `.download`,
  `.upload` and `.password` (wrong passwords).
- **Public pages** (`sharelinks.Public`, mounted at `/s/` by hardyd,
  outside `/api` and the desktop session). Server-rendered `html/template`
  pages, one stylesheet and the mark (`/s/-/static/`), no scripts:
  `Content-Security-Policy: default-src 'none'; style-src 'self';
  img-src 'self'; form-action 'self'; frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer`, noindex. Every request: per-IP (240/min)
  and per-token (600/min) limits; look the link up by hash; check it is not
  revoked, expired or used up; load the creator now (disabled, deleted or
  gone from the domain stops it); check the password cookie (an HMAC over
  link id, password hash and expiry, keyed per process, path `/s/<token>`);
  and `Stat` the target as the creator. Then `List`, `Open` or `Create` as
  the creator through `files.Access`. Sub paths are cleaned (no `..`, no
  hidden `.recycle`, `.zfs`, `.hardyos*`) and joined below the link's path;
  listings and zips leave hidden names out and never touch snapshots.
  Downloads are `attachment` with `Content-Security-Policy: sandbox`, Range
  via `http.ServeContent`, counted and audited once per download (decision
  103): every GET of a file is counted unless it asks for exactly one range
  that doesn't include byte 0 (parsed as ServeContent does, whitespace and
  all; an If-Range that would send the whole file counts too) **and**
  carries the download ticket the counted response set (cookie
  `hardyos_dl_<id>_<path hash>`, path `/s/<token>`, HMAC over link id,
  file path and expiry, 6 hours). A used-up link still lets a ticketed
  resume finish; nothing else. HEAD is never counted or audited and reads
  no folder. Folder downloads stream a zip, always counted whatever Range
  says, at most one at a time per link and two per address (429), at most
  20 000 entries, 32 levels and the link's zip cap (`max_zip_bytes`,
  default 20 GB, 1 MB-1 TB); a bound ends the zip with a "Not included.txt"
  note, any other failure aborts the connection. Zip entry names have `\`,
  `:` and control characters replaced by `_` (the File Manager's zips too).
  Uploads are multipart, same-origin only, never replacing a file, names
  starting with `.` or with control characters refused; each link has an
  upload budget (`max_upload_bytes`, default 10 GB, 1 MB-1 TB) reserved in
  8 MiB steps as bytes arrive (`Store.ReserveUpload`, atomic in SQL) and a
  per-file cap (5 GB, `Public.MaxFileBytes`); a failed or refused file is
  deleted permanently (`DeleteItem(..., permanent=true)`), never recycled,
  and its reservation given back. Wrong passwords lock one address out of
  one link for 15 minutes after five tries, and the link for everyone only
  after 200 from all addresses in 15 minutes (`auth.LoginLimiter`).
- **Client address.** One helper, `internal/clientip`, gives the address
  for audit, sign-in limits and link limits: the peer, or the right-most
  untrusted `X-Forwarded-For` entry when the peer is one of
  `-trusted-proxies` (`api.Config.TrustedProxies`, empty by default, so the
  header is ignored until the reverse proxy sets it). The debug request
  log writes link paths as `/s/…`, never the token.
- **Wiring.** `api.Config.Files` is the `files.Access` from part C; while
  it's nil, links can't be made and existing ones say they don't work any
  more. The dev server proxies `/s/` to hardyd too.

## SFTP and WebDAV

File sharing part E ([plans/file-sharing.md](plans/file-sharing.md)
section 5; user guide in [file-sharing.md](file-sharing.md#sftp-and-webdav-from-anywhere)).
Both are for domain accounts only; both off until File Services turns
them on (`settings.json`: `sftpEnabled`, `webdavEnabled`) and per folder
(`services.sftp`, `services.webdav`, off for new folders).

```
 SFTP client ──22──► sshd (host) ── PAM for uid 100000-999999 only: hardyctl pam-sftp ─unix─► hardyd, then pam_winbind
                       │ Match Group *\* / User *\*,*@*: internal-sftp, chroot /srv/hardyos/sftp/%U
                       ▼
               /srv/hardyos/sftp/101103/{Home,Media,...}   root's 0755, bind mounts (ro for read access)
                                                           → the person's own uid on disk (ACLs decide)
 WebDAV client ─443 /dav/─► hardyd (Basic, Kerberos like sign-in) ── internal/dav ── files.Client ── fileworker (the person)
```

- **SFTP is OpenSSH's.** hardyd-priv (`internal/sftp`, driven by
  `smb.Manager.applySFTP` on every apply: shared folder changes, settings,
  the 10-minute watch) writes `/etc/ssh/sshd_config.d/hardyos-sftp.conf`,
  checks the whole config with `sshd -t` (the previous file is put back if
  sshd refuses it) and reloads `ssh.service` only if it runs (HardlineOS
  never starts or stops sshd). Domain accounts are matched two ways, by
  their groups (`Match Group *\*`: winbind names every domain group
  `HOME\...`, local groups never contain a backslash) and by the name typed
  (`Match User *\*,*@*`), with unquoted patterns that every sshd parses
  the same; both blocks set `AllowGroups hardyos-sftp`,
  `ChrootDirectory /srv/hardyos/sftp/%U`, `ForceCommand internal-sftp -d / -P symlink,hardlink`
  (no links can be made: Immich and other apps would follow them out of a
  shared folder, decision 286),
  `DisableForwarding yes` (and each forwarding switch), `PermitTTY no`,
  `PermitUserRC no`, `PubkeyAuthentication no`, `AuthorizedKeysFile none`,
  `AuthenticationMethods password`; the file ends with `Match all`. With
  SFTP off (or the server out of the domain) the file says `DenyGroups *`
  for the same matches. Local accounts' SSH is untouched. Order on
  every apply (decision 109): views, group, drop-in (`sshd -t`, reload),
  then `sshd -T -C user=<first planned account's NSS name>,host=x,addr=127.0.0.1`
  must show `forcecommand internal-sftp -d / -P symlink,hardlink`, `chrootdirectory <root>/%U`,
  `disableforwarding yes`, `allowgroups hardyos-sftp` (only),
  `authenticationmethods password`, `pubkeyauthentication no`,
  `permittty no` and the forwarding switches off (`sftp.CheckEffective`);
  only then does the PAM block go in. Any failure (no Include, another
  file setting something first, `sshd -T` failing, the session check
  below) takes the PAM block out and File Services shows *SFTP sign-in
  for domain accounts is off until this is fixed*. With nobody to let in
  the PAM block stays out.
- **PAM, sshd only.** A marked block goes in front of `@include
  common-auth` and `@include common-account` in `/etc/pam.d/sshd`:
  `pam_succeed_if uid >= 100000 uid <= 999999` selects domain accounts
  (anything else skips to the usual stack), `pam_succeed_if user ingroup
  hardyos-sftp` refuses non-members before winbind is asked (sshd hands
  PAM a deliberately wrong password for accounts AllowGroups refuses;
  that must not count towards their lockout in AD), then
  `pam_faillock preauth/authfail/authsucc deny=10 unlock_time=900` around
  hardyd's rule and `pam_winbind` (decision 514): `pam_exec
  /usr/bin/hardyctl pam-sftp app` (with `expose_authtok`; the password
  leaves sshd only when it has an app password's shape) jumps to authsucc
  when hardyd says it's an app password with the `sftp` scope; otherwise
  `pam-sftp own` must say the account's own password may be used from
  `PAM_RHOST` (home by decision 441, no two-factor sign-in) before
  `pam_winbind try_first_pass` sees it, and `pam-sftp after` again once
  winbind said yes; a wrong password runs `pam-sftp fail` (recorded,
  counted like WebDAV's) before authfail, and a refused own password dies
  without counting in faillock. hardyctl asks over
  `/run/hardyos-sftp-auth.sock` (`hardyd-sftp-auth.socket`, owner hardyd,
  0600), one JSON line each way, and hardyd answers root alone
  (SO_PEERCRED; `internal/sftpauth`, `api/sftpauth.go`). Without hardyd
  nobody signs in to SFTP. After winbind's yes hardyd syncs the account's
  row from the directory (`SyncDomainAccount`) and checks the rule on it.
  Revoking an app password, signing an account out everywhere and a
  password change end its SFTP sessions through `files.sftp.end_sessions`
  (`sftp.Manager.EndSessions`: sshd/sshd-session processes whose user IDs
  are all the account's; decision 519). winbind still decides the domain password
  (wrong password, turned off, expired, must-change all refused); the
  account block has the same
  membership check. A third block before `@include common-session` gives
  domain accounts `pam_limits` and ends their session stack
  (`pam_permit`, `done`), so common-session's `pam_systemd` (a
  `systemd --user` outside the chroot running `~/.config/systemd/user`)
  never runs for them; `sftp.CheckPAMSession` refuses the edit if a
  `pam_systemd` session line comes before that block (directly or via an
  include). Jumps never cross an `@include`. winbind stays out of the system-wide stacks:
  the image diverts libpam-winbind's pam-auth-update profile, and File
  Services warns if `common-auth` has winbind anyway. Debian's file
  without its includes is refused (`ErrPAMLayout`). Passwords go to the
  domain through winbind's machine-account secure channel, so this works
  on member servers too.
- **Views.** One per domain account (from the domain's turned-on accounts,
  IDs through the NSS helper) that has something to see:
  `/srv/hardyos/sftp/<uid>/`, root's 0755 (`/srv/hardyos/sftp` is a
  private mount, so binds don't spread into other mount namespaces).
  `sftp.Plan` uses the File Manager's rule (`fileworker.Level`: none beats
  all, highest match, admins by Domain Admins / HardyOS Admins gid all
  folders; group rules matched by gid): write → a read-write bind, read →
  read-only bind, none → nothing; Home is a bind of the home dataset. Only
  folders whose mount was verified get a view (decision 105), and a home
  only when the mount table says it's that home dataset's mount; the bind's
  source is opened with `shares.OpenRoot` on that mount's device. Binds
  (decision 108) are `open_tree(OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC)` of
  that descriptor (no `AT_RECURSIVE`), `mount_setattr` to
  `nosuid,nodev,noexec` (+`rdonly`) and `MS_PRIVATE` while still
  detached, then `move_mount` onto the target's O_PATH descriptor; the
  fallback is a non-recursive `MS_BIND`, `MS_PRIVATE` at once, the
  restricting remount, and the bind is dropped if anything appeared
  inside it meanwhile. A view is thus in no peer group: nothing the host
  mounts later shows up in it (no rw or suid copies inside read-only
  views), and nothing unmounted in it reaches the host. Not recursive on
  purpose: a dataset mounted inside a shared folder is an empty folder in
  views (accepted: ZFS makes mountpoint folders root's 0755, writes there
  would land hidden under the child mount on the host; SMB, WebDAV and
  the File Manager see the child). Every sync and release first makes
  the root private and then everything below it (`MS_PRIVATE`, then
  `MS_PRIVATE|MS_REC`), which also detaches binds made by earlier
  versions from the shared folders' peer groups before anything is
  unmounted. The sync manages only mounts exactly at
  `<root>/<uid>/<name>`: one is kept only if it's alone there, has
  nothing mounted inside, has the planned read-only flag, is restricted
  and private, shows the dataset's root (mountinfo field 4 `/`), the
  dataset as source and the verified device; anything else there is
  unmounted (detached with what's inside, if busy) and bound again;
  nothing deeper is ever unmounted by itself. Existing folders in the
  views are never chowned or chmodded (one could be a shared folder's top
  mounted there): only ones just made; a target on another device than
  its folder (something mounted) or still holding a mount that couldn't
  go is skipped. Folders are only ever `rmdir`ed when empty, never one
  something is mounted on. The
  `hardyos-sftp` system group (`gpasswd -M`) lists exactly the accounts
  with a view, as NSS names them. Before a folder is deleted
  (`ShareHook.BeforeDelete`) and before a pool is exported or destroyed or
  a dataset destroyed (`priv.Server.OnRelease`, called by the storage ops)
  its binds are unmounted, and the dataset (with everything below it)
  is held out of the views until the operation is over
  (`ShareHook.AfterDelete`, the done function `priv.Server.OnRelease`
  takes; at most 30 minutes), so the watch can't bind it again in
  between. Domain administrators get no view unless
  `settings.json` `sftpAdmins` (File Services › *Domain administrators
  too*) is on. Views are rebuilt after a reboot by the watch.
- **WebDAV is hardyd's.** `/dav/` (and `/dav`, plus `OPTIONS /` for
  Windows) in `api/handlers_dav.go`: HTTPS only (403 on plain HTTP unless
  the dev `Insecure` flag), WebDAV and the folders' switches from
  `files.status` (cached 15 s), Basic sign-in with
  `auth.SignIn.AuthenticateDomain` (a local HardlineOS account's name is
  refused without its password being checked, answered 401 like a wrong
  password and counted against the address and `dav-local:<key>`, never
  the account's own key), the desktop's limiter keys
  (`ip:<addr>` via the trusted-proxy aware client address, and the
  account's key for every spelling), 503 without counting when the DC
  can't be asked. A password that worked is remembered for 2 minutes
  under HMAC-SHA256(per-process random key, account key + password); the
  account row is read again on every request (turned off here = out), and
  domain groups refresh like a session's. Successful sign-ins are audited
  at most hourly per account, failures always, rate-limited ones once per
  key per 15 minutes (with the count refused since); uploads, deletes,
  `MKCOL` (`files.mkdir`), modification times set by PROPPATCH
  (`files.settime`), moves (source and destination) and COPY
  (`files.copy`, from where) are audited with detail `webdav`. Request
  limits (decision 110): bodies other than PUT's at most 1 MiB;
  `PROPFIND` with `Depth: infinity` (or none) 403 with
  `<D:propfind-finite-depth/>`; `POST` 405; COPY/MOVE `Destination` is
  cleaned and must stay below `/dav`, the same file or folder as the
  source (after cleaning and resolving) or a folder into itself is 403
  before x/net/webdav (which would delete the destination first) sees
  it, and it gets the cleaned, escaped paths; LOCK timeouts are capped
  at an hour (the `Timeout` header is rewritten so the answer matches),
  256 locks per person, 8192 in all, owner notes over 1 KiB dropped.
- **The FileSystem** (`internal/dav`, `golang.org/x/net/webdav` with a
  memory lock table per person) maps `/<Folder>/<path>` to `files.Service`
  calls as the person; the top is virtual (nothing can be made, moved or
  deleted there); hidden names never listed or reachable; files open
  lazily (a listing doesn't start a worker per file; content types come
  from names); uploads stream into `.hardyos-upload-<id>` and are
  `Replace`d into place on Close only if the body, writes and (for COPY)
  the source read all succeeded, else deleted; replacing an existing file
  (PUT, or COPY/MOVE with Overwrite) first opens it for writing as the
  person (`OpenWrite`; refused = 403, nothing changed), and in a folder
  with a recycle bin its old version is recycled just before the rename
  (without a bin the rename replaces it in one step; if the rename then
  fails the old version is in the bin, not lost); deletes use the recycle
  bin; PROPPATCH stores nothing (answered 200; `Win32LastModifiedTime`
  sets the modification time). Every response has `Content-Security-Policy:
  default-src 'none'; sandbox`, nosniff, no-store, and GET/HEAD
  `Content-Disposition: attachment`.
- **Tests.** `internal/sftp` (drop-in rendering, PAM edits on Debian's
  file incl. faillock, the membership check and jump targets, the session
  check, planning, view sync with a fake mounter that models propagation
  (migration of shared binds, every keep condition, never chmod an
  existing target, never mount over a mount that stayed), held datasets,
  `sshd -T` parsing and PAM only after it, rollback of a refused config;
  `TestRealSSHD` checks the drop-in and `CheckEffective` with a real sshd
  when `HARDYOS_SSHD` is set; `TestRealBindNamespace` makes real binds
  both ways in a private mount namespace of its own when
  `HARDYOS_MOUNT_NS=1` as root: private, read-only, child mounts not
  propagated, an old shared view replaced without unmounting anything on
  the host), `smb` `TestApplySFTP` (views from rules and accounts,
  administrators only with the switch, release, leave), `api` `TestDAV*`
  (browse, hidden names, read/write/move/copy/delete/lock, a broken
  upload, PUT/COPY/MOVE over a read-only file, the old version in the
  bin, depth, POST, body and lock limits, Destination spelled as the
  source, audit rows, dead properties, sign in, local names, cache,
  lockout shared with the desktop, DC down, switches, HTTPS),
  and `TestSFTPMemberIntegration` (CI's Samba job, `HARDYOS_DC_INTEGRATION=1`):
  a real DC, the host's Samba joined, a private sshd on port 2222 (in a
  fresh private mount namespace per (re)start, with a copy of `/etc/pam.d`
  whose common-* stacks have no winbind, as on the image), SFTP as
  domain users by rule, no TTY, no tunnels, refused passwords and
  accounts, the domain administrator refused by default, a faillock
  lockout after ten wrong passwords, and an overriding drop-in caught by
  the effective-config check (PAM off, problem shown) and recovered.

## Remote access (NetBird)

User guide: [remote-access.md](remote-access.md); contract:
`docs/plans/remote-access.md` sections 1-3 (part A); decisions 111-115.

```
 Browser ──https──► NetBird proxy (on the NetBird server: certificates, sign-in in front)
                        │ WireGuard (NetBird network), Host passed through,
                        │ X-Hardyos-Gateway: <secret>, X-Forwarded-For
                        ▼
              hardyd app gateway  <NetBird address>:44200 (TLS, desktop cert)
                 ├─ <desktop>.<base>, sso.<base>, files.<base> (/s/ only) ──► hardyd's own handler (real client address)
                 └─ <app>.<base> ──────► 127.0.0.1:<app's web port>
```

- **The NetBird client.** The image installs NetBird's own Debian package,
  pinned by version and SHA-256 and checked against NetBird's signing key
  shipped in the repository (`os/live/config/hooks/normal/0150-netbird.hook.chroot`);
  `netbird.service` stays off. hardyd-priv's `netbird.status`,
  `netbird.join` (setup key in `NB_SETUP_KEY`, never argv), `netbird.leave`
  (confirmation = the management host) and `netbird.settings`
  (`internal/netbird`, `priv/netbird_ops.go`) run the client; a root-owned
  marker in `/var/lib/netbird` records the join, so hardyd-priv starts the
  service again after an update (updates carry `/var/lib/netbird/*.json`
  over). Interface `wt0`.
- **Publishing** (`internal/publish`). Settings in hardyd's database
  (`settings` 'remote.publish'; table `remote_services`, migration
  `0009_remote_access.sql`; `remote.base_domain` and `remote.desktop_name`
  for the sign-in provider's issuer). The NetBird access token, the gateway's
  shared secret and app passwords/PINs are sealed with AES-256-GCM
  (additional data = the setting's name) with the key hardyd-priv's
  `secrets.key` gives for purpose `remote-access` (`Sealer.Source`;
  without it, a 0600 key file outside the database, for development). The sync lists NetBird's services and only ever
  touches those named `hardyos-<instance>-…`: one per published thing
  (the desktop, NetBird-only unless an administrator confirms public;
  `sso.<base>` for HardlineOS's sign-in provider, always public with nothing
  in front; `files.<base>` for share links while one is active or public
  share links are on, its targets blocking everything but `/s/`; and each
  app),
  target = this server's peer (looked up by its NetBird address), HTTPS to
  port 44200 with `skip_tls_verify` (the hop is inside WireGuard),
  `pass_host_header`, and the secret as a custom header. NetBird-only =
  `private` + `access_groups` (needs a domain whose cluster
  `supports_private`); public = `bearer_auth` (SSO), `password_auth`,
  `pin_auth` or nothing. Changes are detected by a hash of what was sent
  (passwords by their sealed form) and by comparing what NetBird shows;
  `access_restrictions` are sent back as NetBird has them. A problem that
  affects everything (no token, not connected, domain missing) changes
  nothing. The setup check lists domains, clusters and groups, resolves
  `hardyos-check-<random>.<base>` to verify the wildcard CNAME (following
  the cluster's own CNAME chain) and compares NetBird's identity providers
  with HardlineOS's own OIDC issuer (`Config.SSOIssuer`, part B).
- **Jobs.** `remote.join`, `remote.leave` (removes HardlineOS's services
  first), `remote.settings`, `remote.service`, `remote.sync`,
  `remote.domain`, all locked on "remote"; secrets reach them through the
  in-memory secret box. `RunRemote` syncs at start, every 10 minutes and two
  seconds after any app job finishes (install, update, remove, reconfigure,
  rollback), audits syncs that changed something (actor `hardyos`), and
  re-reads the NetBird address every 30 seconds.
- **The app gateway** (`api/appgateway.go`) listens on the NetBird address
  only while something is published. It accepts a request only from the
  NetBird network with the shared secret (NetBird's API doesn't say which
  peers are its proxies; the secret proves the request came through a
  service HardlineOS made), drops the secret and `X-Netbird-*`, takes the
  client from the right-most `X-Forwarded-For` and routes by Host. The
  desktop gets hardyd's own handler with `RemoteAddr` set to the client, so
  sign-in limits and the audit log see real addresses. Apps get the window
  proxy's protections (`crossSiteRequest`, access rechecks every 30 s,
  WebSocket tracking and closing, frame headers allowing the desktop's
  published origin) without cookie renaming: cookies lose `Domain` (no app
  can set them for its siblings) and `hardyos_*` ones are dropped both
  ways. Sign-in goes through HardlineOS's own provider (`appgateway_signin.go`):
  every app host is a redirect URI of one managed client
  (`Clients.Ensure("remote-gateway")`, its secret sealed in
  `remote.gateway_client`); the app host sets `__Host-hardyos_gw_state`
  and redirects to `https://sso.<base>/authorize` (code, PKCE, nonce); its
  `/__hardyos/callback` needs the matching state cookie, exchanges the
  code in-process, checks the ID token's issuer, audience, expiry and nonce,
  maps the subject to the account (`Provider.UserForSubject`), checks
  `mayUse` and sets `__Host-hardyos_gw` (HttpOnly, Secure, SameSite=Lax).
  Gateway sessions live with the window proxy's (account and access
  revocation every 30 s, app jobs drop them). `files.<base>` routes only
  `/s/...` to hardyd's share link pages. Per
  app, "HardlineOS sign-in" can be off for apps with native clients.
- **Opening.** `POST /apps/{id}/open` from the desktop's published host
  answers `https://<app>.<base>/` (`published: true`); elsewhere the
  window proxy as before. `GET /apps` lists published addresses. The
  desktop's CSP adds `frame-src https://*.<base>` while apps are published.

## Virtual machines

Phase 5 part C (decisions 120-125; user guide `docs/vms.md`; plan
`docs/plans/vms.md`). QEMU/KVM through libvirt, driven only by hardyd-priv.

```
 browser ──► hardyd  /api/v1/vms*  (admin, jobs + audit)   ──► hardyd-priv  vms.* ops ──► virsh / libvirt ──► QEMU
                     /vms/{id}/console/ws  ◄── VNC socket fd (SCM_RIGHTS) ◄──┘     │
                                                                                  ├─► zfs: <pool>/vms/<id>, zvol disks, snapshots
                                                                                  ├─► ISOs shared folder (verified fds only)
                                                                                  ├─► network.Manager.EnsureBridge (br0, rollback)
                                                                                  └─► devices.Host (part D): Check / Prepare / Release
```

- **Code**: `internal/vms` (spec and validation, templates, domain XML,
  manager, storage and snapshots, ISO library and downloads, imports,
  cloud-init, console tokens), `priv/vms_ops.go`, `api/handlers_vms*.go`
  and `api/vmconsole.go`, the bridge in `internal/network/bridge.go`, web
  in `apps/vms/`.
- **Spec, not XML**: hardyd sends a `vms.Spec`; hardyd-priv normalizes and
  validates it against the host (CPUs, memory, pools, Secure Boot firmware
  from QEMU's firmware descriptors, swtpm) and renders the domain XML with
  `encoding/xml`. Architecture differences (machine type, SATA, TPM model,
  Hyper-V enlightenments, SMM) are a table keyed by `GOARCH`; UEFI uses
  libvirt's firmware auto-selection, so no firmware path is in the code.
  Device fragments from part D must parse as 1-8 `<hostdev>` elements
  without namespaces; the whole document is checked again before
  `virsh define --validate`.
- **Where a VM lives**: `<pool>/vms/<id>` (`org.hardyos:vm=<id>`, mounted,
  `exec,setuid,devices` off, mode 0711) holds `vm.json` (0600), `nvram.fd`,
  `tpm/` and `cloud-init.iso`; disks are sparse zvols
  `<pool>/vms/<id>/diskN`. hardyd-priv finds VMs by listing datasets with
  the property and reads `vm.json` only when root wrote it. At start it
  waits for libvirt, defines every VM afresh, releases devices of VMs that
  are off, and starts VMs set to start with the server in order.
- **Lifecycle**: start = check media, give QEMU read access to the discs
  (ACL on the descriptor), restore TPM state, `devices.Check` +
  `Prepare`, define with the fragments, `virsh start`, put VLAN NICs on
  their VLAN, then redefine without devices (the stored definition never
  holds them). A watcher reads `virsh domstats` every 3 s: CPU use, memory
  (balloon stats), and VMs that stopped by themselves get `afterStop`
  (devices released, TPM state saved to the pool). Graceful stops ask the
  agent, then ACPI; the stop job waits up to 3 minutes.
- **Network**: `network.Config.Bridges` (`br0` over a port or bond, the
  port's MAC kept, VLAN filtering on, VIDs 2-4094 on the uplink).
  `EnsureBridge` builds it from the default route's interface, applies it
  like any change (saved first), checks the bridge got the old address and
  the router answers, and confirms or undoes it. The domain controller's
  `HoldNetwork`/`ReleaseNetwork` run around any change that adds or removes
  a bridge.
- **ISO library**: the `isos` shared folder. Listing, downloads (https
  only, internet addresses only, optional SHA-256, background task with
  progress followed by the hardyd job) and deletes go through the folder's
  verified mount and `openat2(RESOLVE_BENEATH|NO_SYMLINKS)`.
- **Console**: `vms.console` issues a 60-second one-time token for one VM;
  `vms.console.open` redeems it, finds the VNC socket in the live domain
  (only libvirt's own folders accepted), connects and hands the
  connection over. hardyd relays it over a WebSocket to noVNC, rechecking
  every 15 s the desktop session the WebSocket came with (the same cookie
  the session check reads: `__Host-hardyos_session` over HTTPS,
  `hardyos_session` over plain HTTP; never the old name on a published
  host), so it works on the desktop's published address too.
- **Tests**: golden XML files per template (`internal/vms/testdata`), a
  ZFS/libvirt simulator for the manager, priv ops over a real socket, the
  API with a stub root helper (including the console relay), the bridge
  with rollback and the DC's move onto it, web component tests, and
  `TestLibvirtIntegration` (real ZFS, libvirt and KVM; CI job "Virtual
  machines (KVM)").

### VM polish (phase 9, decisions 410-419; plan `docs/plans/vm-polish.md`)

- **Verified catalog** (`vms/catalog.go`): `vms.catalog.fetch {image}`
  takes a name only. Each image lists its URLs and hosts; the client's
  redirects must stay on them. Checksums: Ubuntu `SHA256SUMS` + detached
  signature against the pinned key (`ubuntu-cloud-images.asc`,
  `golang.org/x/crypto/openpgp` detached checks only), Debian
  `SHA512SUMS` over TLS, HAOS and virtio-win pinned. Files go to the pool's
  root-only `<pool>/vm-catalog` (`vms/catalogstore.go`: `os.Root`, files
  0444, a `.verified` record per file checked at every use), never the ISOs
  share; the VirtIO disc is attached from there. The task's `digest`
  goes into `Disk.Import.Digest`; `stageImport` hashes what it copies and
  refuses a mismatch. The create job's order: catalog fetch, bridge,
  VirtIO disc, `vms.create`, import or `vms.clone`, start.
- **Unattended Windows** (`vms/unattend.go`): `AnswerFile` renders
  autounattend.xml with `xml.EscapeText` on every value (all of them are
  pattern-checked too); `writeUnattend` makes the answer disc with xorriso
  in `/run/hardyos-unattend/<uuid>.iso` (QEMU-owned 0600, made in a 0700
  staging folder). `RegisterFirstLogonHook(name, fn)` is how other features
  add first-logon commands (Go only, given `HookVM`). `Start` answers the
  boot prompt once and leaves devices out while `Unattend.Pending`; the
  watcher's `checkInstalled` ends the install when `guest-ping` answers.
- **Saved templates** (`vms/usertemplates.go`): `MakeTemplate` holds the
  VM's lock while a background task snapshots it, `zfs send | zfs receive`s
  each disk to `<pool>/vm-templates/<id>/diskN@template` and writes
  `template.json` with `Generalize(spec)`; `StartClone` copies a template
  disk into a new VM's disk after `vms.create` (which skips creating
  `Clone` disks).
- **Schedules** (`vms/schedule.go`): `RunSchedules` (hardyd-priv, every
  minute, `TryLock` per VM) takes `vm-auto-<kind>-<slot>` snapshots with `takeSnapshot`
  (freeze/thaw as for manual ones) and prunes each kind; `Update` keeps
  `Schedule`, `vms.schedule.set` changes it.
- **USB hot-plug** (`vms/usb.go`, `devices/hotplug.go`): `devices.HotPlugger`
  checks and records the device as the running VM's; the fragment is
  re-checked by `checkFragment` and attached with `virsh attach-device
  --live` from a private file in the VM's folder.
- **Console**: `qemu-vdagent` channel (clipboard), `ich9` sound card with a
  `none` audiodev wired to the VNC display; the web client wraps noVNC's
  RFB (`apps/vms/qemuAudio.ts`) to add pseudo-encoding -259 and parse
  QEMU audio messages, played with Web Audio.

### Game streaming (phase 9, decisions 400-409; plan `docs/plans/streaming.md`)

- **Root** (`vms/streaming.go`): `prepareStreaming` (in `Create`, before
  validation) checks the unattended install, the bridged first card and the
  password, adds the `streaming` disc and the `sunshine` hook, makes the RSA
  key and self-signed certificate and sets `Spec.Streaming{Sunshine, User,
  CertSHA256}`; `writeStreaming` builds the `HARDYOS_STREAM` disc with
  xorriso (`-graft-points`: the staged files at the top, the two catalog files
  from `<pool>/vm-catalog` after `checkStamp`). `setup.ps1` comes from
  `streaming_setup.ps1.tmpl` (`text/template`, values pattern-checked, CRLF).
  `checkInstalled`, `Delete`, `afterStop` and `Update` delete the disc as they
  do the answer disc.
- **Forwarding** (`vms/streamfwd.go`): `syncStreaming` (Watch, every 30 s;
  after publish, stop, delete) computes the one wanted forward
  (`desiredForward`: published, running, NetBird connected via
  `Manager.NetBird` = `priv.VMNetBird`, address from `vmAddress`), renders
  `RenderStreamingNFT` and `StreamingIPTables` (every value checked by
  `StreamForward.check`, sources = the chosen `streaming.peers`) and loads
  them only when they change, else checks the live table and chain
  (`liveStreamingOK`); `StopStreaming` runs when hardyd-priv exits.
  `vmAddress` uses `ip -j neigh` (one REACHABLE entry), the guest's
  addresses and `bridge -j fdb` (the MAC on the VM's tap only). The app
  gateway records the addresses NetBird's proxy came from
  (`remoteRuntime.sawProxy`) so they can't be chosen. Ops
  `vms.streaming.info` (address, pin, forwarding, NetBird address) and
  `vms.streaming.publish`.
- **hardyd** (`internal/streaming`, `api/handlers_vms_streaming.go`): the
  sealed account store (`vm_streaming`), the pinned Sunshine client, the
  panel/reveal/pair/unpair/remote endpoints; `registerVMStreamingJobs`
  re-registers `vms.create`/`vms.delete` with the account store (fetch the
  two catalog files, make and seal the password, pass it to `vms.create`;
  forget it on delete). Web: `apps/vms/Streaming.tsx`, the wizard's
  `setsUpStreaming`.

## Devices and GPUs

Phase 5 part D (decisions 126-130; user guide `docs/gpus.md`). Two packages
run inside hardyd-priv: `internal/devices` (inventory, IOMMU, passthrough,
GPU ownership, vGPU slices; `devices.Host` implements the `devices.Manager`
contract in `contract.go` that the VM engine calls) and `internal/gpu`
(NVIDIA driver and vGPU host driver installs, the update hook). Named ops in
`priv/devices_ops.go`; API in `api/handlers_devices*.go`; web in
`apps/vms/devices/` (the Control Panel's Devices & GPUs view and the device
pickers the VM wizard imports).

- **Inventory** reads sysfs and procfs only (any architecture): PCI functions
  with vendor/device names from `pci.ids`, plain-words class, driver, IOMMU
  group, `reset_method`; IOMMU groups with an explanation of what lending one
  member means; USB devices (not root hubs or interfaces); GPUs grouped by
  slot with their functions (HDMI audio, USB-C), VRAM (amdgpu sysfs,
  `nvidia-smi`), owner, processes using them, vGPU slices and hints (AMD
  reset bug list, no reset method, console card). Host-critical devices are
  found from the boot configuration, `zpool list -v -H -P`, mounted block
  filesystems (`/proc/self/mountinfo` device numbers) and swap, following
  `slaves/` (dm, md, LUKS, multipath) and NVMe multipath heads
  (`multipath/`, the subsystem's controllers) down to controllers, and the
  default routes (walking `lower_*` and `brif` links down to physical ports).
- **Root's state on the shared dataset**: `rootfile.RootStateDir`
  (`/var/lib/hardyos/root`, root 0755, checked on every access) holds
  `kernel-args.json` and the ROM library; every root write into hardyd's
  directory goes through `rootfile.WriteAtomic` (no symlinks followed, random
  `O_EXCL` temp file, `renameat`), reads through `rootfile.ReadFile`
  (decision 131).
- **System lock**: `syslock` serialises boot menu writers, update ops and GPU
  tasks (in-process, plus an flock on `/run/hardyos/system.lock` shared with
  `hardyctl boot-sync`; decision 133).
- **Kernel arguments**: `boot.KernelArgsPath` on the shared dataset, rendered
  by `boot.Sync` into every entry (`RenderGrubWithArgs`). "Turn on IOMMU"
  (`devices.iommu.enable`, a job) adds the CPU vendor's flags.
- **Lending** (`Prepare`, called by the VM engine before `virsh start`):
  check everything first (`Check` returns every problem as `devices.Problems`),
  record the plan in `/run/hardyos/devices/state.json`, then bind each
  function and group companion to `vfio-pci`, create vGPU instances, and
  return libvirt `<hostdev>` fragments (`managed='no'` for PCI; mdev by
  UUID; USB by vendor:product with `startupPolicy='optional'`, or by the
  bus/device a port has at start). A failure undoes everything.
  `Release` (after the VM stops) removes slices and rebinds each device to
  the driver recorded for it; a device that won't rebind is listed as
  stuck. `Reconcile` (at start, and from the Devices view) releases devices
  of VMs libvirt doesn't list as active (`virsh list --name`, any active
  state); when the list can't be read nothing is released. Sysfs writes have
  a 30 s deadline; a hanging one leaves the device stuck, not the lock held.
- **GPU drivers**: tasks in hardyd-priv (`gpu.nvidia.prepare`, `.install`,
  `.remove`, `gpu.vgpu.install`, `.remove`), one at a time, each with a
  64 KiB log; `gpu.task` reports progress and hardyd's jobs follow it every
  2 s, so no privileged call is long. apt sources: Debian `non-free` (in the
  image; added for older systems) and NVIDIA's container toolkit repository
  with the pinned key embedded in hardyd-priv. Root's state, the licence
  agreement and the admin's vGPU driver file are in `/var/lib/hardyos-gpu`
  (root, 0700), never in hardyd's `/var/lib/hardyos`.
- **Updates**: `update.Updater.Hooks` run after `install.FinishRoot` and
  before `boot.Sync`. `gpu.Manager.PrepareNewRoot` copies root's GPU
  directory into the new system, reinstalls the packages (or reruns NVIDIA's
  vGPU installer per kernel) in a chroot, checks the DKMS module exists for
  every kernel and rebuilds the initramfs; an error removes the new boot
  environment and the current version stays. The driver goes in only at the
  version the licence was agreed to (else `gpu.ConsentError`), unless the
  admin chose `gpu.nvidia.skip-next-update`, which leaves the drivers out
  once and marks the new system's record `reinstallNeeded`.

What only real hardware can verify (no GPUs in CI): rebinding NVIDIA cards
with `nvidia_drm` loaded, AMD reset behaviour and vendor-reset, GPU ROM
needs, `boot_vga` consoles going blank, NVIDIA's vGPU driver on Debian's
kernel (mdev and per-VF type files, `sriov-manage`, the installer's
`--kernel-name`/`--skip-module-load` in a chroot), Intel SR-IOV with
i915/xe, the exact Debian package set and the licence file location in it,
and IOMMU flags on real firmware.

## Cloud backups

Phase 6 part A (decisions 160-172, security review 223-233; user and developer guide
[backup.md](backup.md)). Versioned, encrypted backups of shared folders,
apps, VMs, the mail server (decisions 460-469) and the server's settings to S3-compatible storage or Backblaze
B2, with restic doing the storage.

```
 browser ── /api/v1/backup*, /files/backups* ──► hardyd (internal/cloudbackups)
                                                  tasks, runs, schedule, jobs ──► hardyd-priv cloudbackup.* ops
                                                                                    │ internal/cloudbackup (Root)
                                         ZFS snapshot ─► mount -t zfs (ro) at /run/hardyos-backup/mnt/<kind>/<id>
                                         zvol snapshot ─► read-only clone ─► stream     │
                                                                                    ▼
                                    restic (/usr/lib/hardyos/restic) ── CONNECT proxy (egress guard) ──► bucket
                                                                                    │
                                  restore ─► restic into <pool>/hardyos-restore/<id> ─► fd-safe copy / file workers
```

- **Code.** Root side `internal/cloudbackup`: `target.go` (destinations,
  validation), `egress.go` (address rules and the CONNECT proxy),
  `restic.go` (the only place restic is run), `store.go` (sealed
  destinations), `run.go` (backups), `versions.go` (versions, browsing),
  `restore.go` and `copy_linux.go` (restores), `rebuild.go` and
  `baremetal.go` (rebuilds and the installer), `tasks.go` (long work as
  tasks), `volumes.go` (ZFS). Ops in `priv/cloudbackup_ops.go`; hooks in
  `apps/backup.go`, `vms/backup.go`, `backup.Root.StageContents` and
  `fileworker.Server.DoIn`. hardyd side `internal/cloudbackups` (tasks,
  runs, schedule, upkeep, jobs, `Notifier`), `api/handlers_cloudbackup.go`,
  and the installer's step in `installer`. Web: `apps/backup/` (tabs:
  Tasks, Restore, Destinations, History; `tabs.ts` takes more, such as
  replication), `apps/files/CloudVersions.tsx`, the installer's "Restore
  from backup" step.
- **Destinations** are root's: `/var/lib/hardyos/root/cloudbackup/targets.json`
  holds each destination with its access keys and repository key sealed
  (AES-256-GCM, key from `priv.RootKeyFor(keys, "cloud-backup")`, bound to
  the id). Saving one is a job: hardyd-priv checks the endpoint's addresses,
  then `restic cat config` (bounded to 90 s, since restic retries an
  unknown key for minutes): no repository = `restic init` with a new key;
  a repository there = refused unless its key is given. hardyd only knows
  destinations by id; the API shows the access key's last four characters.
- **restic** runs only in `Restic.run`: fixed binary, fixed environment
  (PATH, cache `/var/cache/hardyos-restic`, `RESTIC_REPOSITORY`, the S3 or B2
  keys), the repository key on fd 3, arguments from validated values, a
  process group of its own (SIGINT on cancel, SIGKILL 15 s later), stderr
  bounded. Every connection goes through a per-run CONNECT proxy on
  127.0.0.1 that only reaches the destination's host and port and dials an
  address it resolved and allowed itself (`AddrAllowed`, never this
  server's own). In hardyd-priv restic is sandboxed (`sandbox_linux.go`):
  its own network and PID namespaces, an allowlist root (tmpfs with only
  the binary, the CA bundle, a minimal /dev, its own /proc and the run's
  folders), the `hardyos-restic` user with only the run's capabilities,
  and a seccomp filter allowing only internet sockets (decisions 232, 236).
- **Recovery kit.** `cloudbackup.kit` is behind hardyd's re-auth, rate limit
  and audit; hardyd-priv writes kits, new destinations and settings
  backups to the journal (decision 235).
- **Backups** run as a hardyd-priv task followed by the hardyd job
  `backup.cloud.run` (polls `cloudbackup.task`, cancels with
  `cloudbackup.cancel`). Per item: a snapshot `@hardyos-cloud-<run>`,
  mounted read-only at its stable folder, backed up with `--one-file-system`
  (`.recycle` and unfinished uploads left out), unmounted and destroyed;
  VMs through `vms.Manager.BackupSnapshot` (frozen with the agent) and a
  read-only clone per disk read as a stream; the settings as a sealed
  `.hbak` from hardyd's database copy and `backup.Root.Collect(secrets)`.
  Then the run's manifest and the task's retention (`forget --tag
  task=<id> --group-by paths`). One task per destination at a time.
- **Versions and browsing.** `cloudbackup.versions` groups the
  repository's snapshots by run (cached 30 s); `cloudbackup.browse` lists
  one folder of a share's or app's snapshot (`restic ls`, not recursive),
  hidden names left out; for a person (Who set) only shared folders whose
  rules let them in (`fileworker.Server.RulesLevel`).
- **Restores** (`backup.cloud.restore`): restic restores the chosen paths
  with their full paths into a new staging dataset on the target's pool;
  administrators' restores then copy by descriptors (`copyEntry`: owner,
  mode, ACLs, times kept; links re-made, never followed; in place, into a
  new folder, or a rollback that also removes what the version doesn't
  have, after a safety snapshot). A person's restore opens each file in the
  staged copy as them (`DoIn`, a file worker with the copy as its root) and
  creates it in the folder as them (`files.create`). Apps go through
  `apps.RestoreData` (the rollback path), VMs through
  `vms.RestoreFromBackup` (off, name typed, a VM snapshot first; disks
  written with `O_EXCL` on the zvol), settings through
  `backup.Root.StageContents` (applied at the next start). Staging has a
  quota (the version's size plus headroom); links never come back into
  apps' or VMs' own files; HardlineOS's own ACL entries come from the
  destination as it is now; an app's source, grants and user ID come from
  the live install (or its package bytes); a VM's spec is checked before
  anything changes and no disk is destroyed; people restore chosen files
  of this server's versions, checked against their access today
  (decisions 223-231).
- **Schedule** (hardyd, every minute): each enabled task's latest slot
  (manual, every N hours, daily, weekly; server time) starts a run, or is
  reported missed when more than 30 minutes late or while the previous run
  still runs; each destination's weekly upkeep starts `backup.cloud.prune`
  and `backup.cloud.check`. Runs (backups, restores, upkeep) are rows in
  `backup_runs`; runs left running by a stopped hardyd are marked failed
  at start.
- **Rebuilding a server.** The live installer's ops
  `install.cloud.probe` / `install.cloud.stage` open the repository from
  the recovery kit, list versions with settings, unpack the chosen one's
  settings archive into the new system's `restore-pending` and leave
  `connect.json`; at the first start `cloudbackup.Root.OnStart` seals it
  into the targets file and records `rebuild.json`, which the Backup app
  offers to finish (`backup.cloud.rebuild`: shared folders from the
  manifest, apps with `apps.RestoreNew`, VMs with
  `vms.RestoreNewFromBackup`).
- **Tests.** restic's `local:` backend in temp folders with folders and
  files as fake datasets and zvols (backups, browsing, every restore mode,
  people's restores, retention, cancel, prune, check), a fake S3 over TLS
  for the credential paths and the egress proxy, a fake restic for the
  command line and environment, real file workers for `DoIn`, the API and
  the schedule with a stub root helper, web component tests, and
  `TestZFSIntegrationCloudBackup` on a file-backed pool in CI's ZFS job.

## Replication between servers

Phase 6 part B (decisions 180-199; guide `docs/replication.md`, which has
the threat model). Scheduled
incremental ZFS replication of chosen shared folders, apps, VMs and the mail server (decisions 460-469) to
another HardlineOS server, over the LAN or NetBird. One way, no promotion yet
(phase 8).

```
 server A (source)                                          server B (receiver)
 hardyd  replication.Service ── HTTPS :44400, TLS 1.3 ───►  hardyd  replication.Service (listens while receiving)
   │  jobs replication.run/restore   mutual TLS, pinned keys     │  per-request pin → paired source
   │  PrivRoot                                                    │  PrivRoot
   ▼  repl.snapshot / repl.send (fd) / repl.prune                 ▼  repl.recv (fd) / repl.recv.state / .prune / .abort
 hardyd-priv  replica.Manager: zfs snapshot -r, zfs send    hardyd-priv  replica.Manager: DRR_BEGIN check,
                                                                      zfs receive -u -s into <pool>/replicas/<src>/<kind>/<id>
```

- **Code**: root side `internal/replica` and `priv/replication_ops.go`
  (`repl.*` ops); hardyd side `internal/replication` (identity, pairing,
  store, receiving server, client, runs, schedule) and
  `api/handlers_replication.go`; web
  `apps/shell/src/apps/backup/replication/`; migration
  `0018_replication.sql`.
- **Streams as file descriptors.** `repl.send` starts `zfs send` (its own
  process group) and hands hardyd the read end of its stdout over the priv
  socket (SCM_RIGHTS); `repl.recv` hands hardyd the write end of a pipe
  whose first 312 bytes root checks before starting `zfs receive` with
  them and the rest. Root keeps a registry of streams (`repl.stream` for
  the outcome and bytes, `repl.cancel` kills the group; 72 h at most, one
  receive per target). hardyd never runs zfs, only moves bytes: on A with
  the task's bandwidth limit and a byte count for the job's progress, on B
  from the request body into the pipe.
- **Identity and pairing.** One ECDSA P-256 key per server, sealed in the
  settings table (`replication.identity`, secretbox purpose
  `replication`). B opens a one-time 128-bit code (sealed in
  `repl_pairing`, 30 minutes, 5 failures) for a pool, quota and minimum
  kept snapshots; A proves the code over both keys' SHA-256 pins on the
  TLS connection, B answers with its own proof and a source id. Pins are
  sealed per row (`repl_targets`, `repl_sources`, AAD = table and id).
- **Wire API on B** (`/repl/v1/`): `pair` (any client certificate, right
  code), and for paired sources `hello`, `items` (PUT names/pools, GET
  replicas with sizes), `state`, `abort`, `stream` (PUT the zfs stream;
  answered after `zfs receive` exits), `prune` (keep = max(task's keep,
  source's minimum)), `snapshots`, `children`, `browse`, `send` (GET a
  replica's snapshot back, outcome in a trailer). The pool and source id
  always come from B's record of the caller.
- **Confinement on B.** `<pool>/replicas` (role `replicas`, never mounted,
  read only), `<pool>/replicas/<source>` (quota), `/<kind>/<item>[/<child>]`;
  every component validated (`replica.Target`), existing datasets checked
  for HardlineOS's role/replica properties before use. The receiving
  administrator's rules per source (`repl_sources`): a required quota,
  minimum kept snapshots and minimum age (received snapshots are stamped
  `org.hardyos:received`; younger ones are never pruned), an optional
  minimum interval, dataset and snapshot counts (root counts them; ZFS's
  limits don't bind root), and browsing (off by default). A pool with
  replicas keeps a 2 GiB reservation on `<pool>/system`. Receive options:
  `-u -s`, file systems `canmount=off`, a mountpoint under
  `/mnt/<pool>/replicas`, `readonly=on`, `exec/setuid/devices=off`,
  `-x sharenfs/sharesmb` and every HardlineOS service property; volumes
  `readonly=on`, `volmode=none`, `refreservation=none`; all
  `org.hardyos:replica=<source>`. Stream policy: single-dataset
  substreams only, known features, no dedup/redacted/holds/clone/raw, the
  asked-for snapshot, incremental over an existing replica, never `-F`.
- **Runs.** Per item: `zfs snapshot -r` (`hardyos-repl-<task>-<UTC>`; VMs
  through `vms.Manager.Frozen`, the guest agent's freeze), then per
  dataset, parent first: resume a token (decoded by A's root and accepted
  only for the task's snapshots of that dataset, by GUID) or send `-i` from the newest snapshot
  whose GUID B has, or the whole snapshot for a new replica. Pruning (both
  sides) only touches the task's labels and only below the newest label
  every dataset of the item has. Runs are jobs (`replication.run`, one per
  task at a time) recorded in `repl_runs`; `Service.Run` ticks every minute
  for due tasks and stale ones, and keeps the listener up while a code is
  open or a source is paired.
- **Notifications** go through `replication.Notifier`
  (`Event{Kind, Severity, Title, Body, Link, Time}`): failure (warning,
  once), stale (critical, once; three intervals, at least an interval and
  an hour), recovered and restored (info). hardyd passes them to the
  alert dispatcher (category `replication`, link `backup/replication`:
  the sending side is the Backup app's Replication tab; Control Panel ›
  Replication keeps the receiving side, decision 234).
- **Restore** pulls a replica's snapshot back (`repl.replica.send` on B,
  `repl.restore.recv` on A, the same stream check): a shared folder as a
  new one (`shares.Manager.RestoreProps`: administrators only, SMB off), a
  VM under its own id when free (`vms.Manager.Adopt`: read and checked
  like any VM on a pool, defined off), an app's data when not installed
  (`apps.Manager.AdoptRestored`: kept data, reinstall to run). Copies carry
  `org.hardyos:restoring=1` until finished; an unfinished one is
  destroyed.
- **Later promotion.** Replicas keep their kind and id in the path and
  B keeps each item's name, pool and task (`repl_source_items`); the
  service properties stripped on receive come back from those records
  when a replica is promoted (phase 8). Raw sends need only the policy
  switch (`Policy.AllowRaw`) and a send flag.

## Monitoring and alerts

Details: [monitoring.md](monitoring.md).

```
 checks (internal/monitor) ─┐                       ┌─► desktop (notifications, per-person read state)
 UPS watcher (NUT protocol) ├─► notify.Event ─► Dispatcher ─┼─► Discord / Slack / Teams / https webhook
 backups, replication ──────┤   Notify(ctx, e)   routing,   ├─► SMTP (Gmail, SES SMTP, any server)
 storage, updates (Center)──┘                    dedup,     └─► Amazon SES API v2 (SigV4)
                                                 rate limit, quiet hours
```

- **Events.** `notify.Event{Kind, Severity, Title, Body, Link, Time}` with
  `Notify(ctx, Event)` is the one way in. Older callers of
  `notify.Center.Send` are forwarded through the dispatcher, so their
  notices are routed too. Routing is per category (the kind before the
  dot) and channel, with a minimum severity or off.
- **Checks** run in hardyd and read through hardyd-priv's read-only ops
  (`zfs.pools`, `zfs.pool.status`, `hw.smart` with `noWake`, `apps.status`,
  `vms.list`, `netbird.status`, `domain.replication`, `system.ping`) or
  world-readable files (/proc, hwmon, cgroups). What they find is kept as
  conditions (`monitor_conditions`): raised once, cleared once, kept
  across restarts.
- **Self-tests and scrubs** run in a maintenance window, staggered: first
  due dates spread over the interval, one long test at a time, none on a
  scrubbing pool, scrubs one pool at a time.
- **UPS.** NUT does the shutting down (`upsmon`, from the driver's low
  battery at HardlineOS's thresholds), so a clean shutdown doesn't depend on
  hardyd. hardyd-priv writes /etc/nut and starts the units (`ups.apply`);
  hardyd reads upsd over TCP.
- **Secrets** of channels and the UPS are sealed with secretbox (purposes
  `notify` and `ups`) and never returned.
- **Outbound safety.** Webhooks and SES go through a client that refuses
  local and private addresses at dial time and never follows redirects;
  SMTP may reach the LAN (a family mail server) but never downgrades
  STARTTLS.
- **History** is a separate SQLite file of float32 chunks in four tiers
  (10 s/1 day, 1 min/7 days, 15 min/90 days, 1 h/2 years) fed by pluggable
  `monitor.Source`s.

## Mail server

User guide: [mail.md](mail.md); decisions 239-249, security reviews 303-319 and 360-364 (the port registry, 303, is HardlineOS-wide).

```
 internet ─25─► VPS Postfix (relay, verify, queue 14 d) ─NetBird─► Postfix :2525 ─► Rspamd milter ─► Dovecot LMTP ─► <pool>/mail/vmail
 apps ─993/465/587─► VPS HAProxy ─PROXY v2─► Dovecot :10993 / Postfix :10465 :10587       (nftables: VPS peer only)
 LAN apps ─993/465/587──────────────────────► Dovecot / Postfix                          Postfix ─587 STARTTLS─► Amazon SES
 Dovecot passdb oauth2 + auth policy ─/run/hardyos-mail-auth.sock─► hardyd (domain passwords: Kerberos with the local DC; webmail tokens; limits)
 phones ─https://mail.<base>─► NetBird proxy ─► app gateway ─► hardyd /dav-mail/ (checks the password) ─► Radicale (gunicorn, Unix socket)
 desktop ─► window proxy (Basic: address + session token) ─► Roundcube (catalog app, 127.0.0.1) ─► Dovecot / Postfix on the host
```

- **Programs.** Debian 13's Postfix 3.10, Dovecot 2.4, Rspamd 3.12 (with
  its own Redis instance `redis-server@hardyos-mail` on a Unix socket),
  Radicale 3.5 and optionally ClamAV, all from the signed archive and off at
  boot. `internal/mail` is root's side and the shared pieces;
  `internal/mail/manage` is hardyd's (settings, store, sign-in checks, DNS,
  SES, Cloudflare, ACME, alerts).
- **Configuration.** hardyd builds a `mail.RootConfig` (domains, DKIM
  selectors, mailboxes with aliases and quotas, group addresses, the VPS's
  NetBird address, SES endpoint and user, limits) plus secrets (derived SES
  SMTP password, the Dovecot ↔ hardyd secret, per-mailbox Radicale
  passwords) and sends it to `mail.apply`. hardyd-priv validates it again
  (`Normalize`), renders every file itself (`render.go`: Postfix main.cf,
  master.cf and texthash maps, dovecot.conf and its passwd-file userdb,
  Sieve scripts, Rspamd local.d, Radicale's config, rights and users, the
  Redis instance, an nftables table), checks them with `postfix check`,
  `doveconf -n`, `rspamadm configtest`, `nft -c` and `sievec` (putting the
  previous files back if any refuses), loads the firewall table and
  (re)starts the units. It remembers the validated setup in
  `/var/lib/hardyos/root/mail.json` (root-only) and applies it again after
  every restart or update once the pool is mounted (`OnStart`), like Docker.
- **Storage.** `<pool>/mail` (`org.hardyos:mail=1`, `exec`, `setuid` and
  `devices` off): `vmail/<domain>/<local>/Maildir` (owner
  `hardyos-vmail`, 0700), `radicale/collections`, `keys/dkim`
  (`0750 root:_rspamd`, keys `0640`), `keys/tls` (`0700 root`). Postfix and
  Dovecot read the certificate from root's copy in `/run/hardyos-mail/tls`.
- **Sign-in.** Dovecot 2.4 has no checkpassword driver; every PLAIN/LOGIN
  sign-in (IMAP, and SMTP through Dovecot SASL) is an OAuth2 password grant
  to hardyd's Unix socket `/run/hardyos-mail-auth.sock` (systemd's
  `hardyd-mail-auth.socket`, hardyd:dovecot 0660, handed to hardyd;
  Dovecot reaches it as its HTTP proxy, decision 304) (`/token`, client secret = the
  shared secret), and every attempt is first put to the auth policy
  endpoint (`/policy`, bearer = the secret; fail closed) with the client's
  real address. hardyd (`manage.Service.CheckLogin`) accepts the mailbox's
  domain password (`auth.SignIn.Authenticate` with `NETBIOS\account`:
  Kerberos with this server's own DC, decision 78), a webmail token, or the
  notification sign-in's sealed password, and only for a mailbox that is on
  and whose account is active. `mail.Throttle` keeps internet and inside
  counters apart (decision 241).
- **Accounts.** Every 2 minutes (and on demand) hardyd lists the domain's
  accounts through `domain.users` and makes a mailbox for each new one,
  marks turned-off and deleted ones and ends their sessions (`mail.kick`:
  `doveadm auth cache flush` and `doveadm kick`).
- **Webmail.** The catalog app `roundcube` (pinned image) is the Mail app.
  Its window proxy listener knows it's the webmail (catalog source only) and
  sends `Authorization: Basic <address>:<token>` on every request, which
  Roundcube's `http_authentication` plugin signs in with; inbound
  Authorization headers are dropped. The token is an HMAC of the window
  session's key, good only while that session is (`sessionAlive`).
- **Calendars and contacts.** `/dav-mail/` (hardyd's mux, and
  `mail.<base>` through the gateway) checks Basic credentials like a mail
  sign-in (throttled like one) and proxies to Radicale, served by gunicorn
  on `/run/hardyos-mail/radicale/radicale.sock` (setgid radicale:hardyd;
  `mail.RadicaleDialer` checks the socket's owner first, decision 319),
  as the mailbox's key with its derived password and `X-Script-Name`.
- **Publishing.** While the mail server is on and its name is
  `<label>.<base>`, Remote Access publishes it (key `mail`, public, nothing
  in front); the gateway serves only autoconfig, autodiscover and
  `/dav-mail/` there.
- **Certificates.** `mail.tls.csr` makes a P-256 key (kept by root as the
  pending key) and a CSR; hardyd does ACME with Let's Encrypt (DNS-01 via
  the Cloudflare token) and hands the chain to `mail.tls.install`, which
  checks it matches the pending key and names the host, then reloads
  Postfix and Dovecot. Uploaded certificates go the same way with their key
  (in memory to the job). Until then a self-signed certificate is made.
- **Alerts.** `manage.Service.CheckHealth` (5 min) and `CheckAllDNS`
  (daily) raise `mail.service`, `mail.queue`, `mail.ses`,
  `mail.certificate`, `mail.dns`; the sign-in listener raises `mail.signin`.
- **Notifications through it.** With a sender set, hardyd keeps an SMTP
  channel "HardlineOS Mail" (127.0.0.1:587, user `hardyos-notify`, sealed
  random password, may only send as that sender); notify's dispatcher pins
  the server's own leaf certificate for loopback hosts (`LoopbackTLS`).
- **API and jobs.** `/api/v1/mail/*` (admin) and `/api/v1/mail/me` (anyone
  with a mailbox). Changes are audited; anything that changes the running
  server is a job locked on `mail`: `mail.apply`, `mail.disable`,
  `mail.sync`, `mail.mailbox.delete`, `mail.certificate`,
  `mail.certificate.upload`, `mail.dns.publish`, `mail.ses.verify`,
  `mail.queue.flush`. Migration `0040_mail.sql`; settings and sealed
  secrets (purpose `mail`) in `settings` under `mail.*`.
- **Tests.** Unit tests for validation, rendering (no-open-relay and secret
  placement invariants), DNS records and checks (fake resolver), client
  settings, the VPS script and check, throttling, the sign-in listener, the
  store, account sync, SES and Cloudflare (httptest); an API test with a
  root helper writing into a temp folder; and `scripts/mail-integration.sh`
  (CI job `mail`): the real programs in a Debian 13 container.
- **Backups and replication** (decisions 460-469, plan
  `docs/plans/mail-backup.md`). The item `mail` in cloud backups and
  `mail/mail` in replication, on by default (migration `0110_mail_backup.sql`).
  `mail.Root.PrepareBackup` writes `.hardyos-backup/config.json` (the
  applied `RootConfig`) and `rspamd.rdb` (`redis-cli SAVE`, copied) into
  `<pool>/mail` before its snapshot, the consistency point. Cloud backups
  add the `roundcube` app's dataset as the `webmail` part. Restores
  (`mail.Root.RestoreFrom`: mailbox, domain, calendars, all; copy or
  overwrite) read a staged copy through `os.Root`, match mailboxes by
  storage key and snapshot `<pool>/mail` before replacing anything; a
  replica comes back as `<pool>/mail-restores/<id>` (read only, mounted in
  `/run/hardyos/mail-restore`) and is destroyed after. Mail replicas are
  never browsable and carry no `org.hardyos:mail`. Rebuild:
  `mail.Root.RebuildFrom` when no mail server is set up. Ops:
  `cloudbackup.mail.contents`; restores go through `cloudbackup.restore`
  (mode `mail`) and `repl.restore.finish` (its `mail` field). API:
  `GET /api/v1/backup/targets/{id}/mail`, `GET /api/v1/mail/restore-targets`.

## Office

Documents open in OnlyOffice Document Server Community Edition (phase 7
part B; user notes in [office.md](office.md); decisions 250-262, security
review 263-269 and 297-302).

```
browser (desktop window, or a share link page)
   │  https://<server>:44250            (office origin: editor page + proxy)
   │  https://files.<base>/s/-/ds/...   (share links from the internet, via the app gateway)
   ▼
hardyd ── /s/-/ds/* ──▶ Document Server  <container address>:80  (catalog app "onlyoffice", no published port)
   ▲                          │
   │  http://host.docker.internal:44251   (internal listener on docker0)
   └─ GET /office/file/<one-time token>   ◀┘  document to open
      POST /office/callback/<key>         ◀┘  who's editing; saves
             │
             └─ files.Service as the participant (file worker, kernel permissions)
```

- **Engine.** The catalog app `onlyoffice` (image pinned by digest, the
  multi-arch index), installed, reconfigured and stopped by the jobs
  `office.enable` / `office.disable` / `office.settings` (lock
  `app:onlyoffice`), never by the App Store's install (refused,
  `managed_app`). It publishes no port. hardyd-priv's `office.dsnet` op
  finds it by its Compose labels and keeps iptables chains in step: only
  hardyd's uid may connect to it (host-network apps and other processes
  can't), it may reach the server only at the docker0 gateway on 44251, and
  nothing it sends on reaches private, link-local, CGNAT, loopback,
  multicast or reserved addresses; hardyd learns its address from the op.
  JWT on for browser, inbox and outbox; plugins, WOPI and macros off; an
  optional fonts share bound read only.
- **Secret.** 32 random bytes as hex, made by hardyd, sealed with secretbox
  (purpose `office`, AAD `settings:office.secret`) in the settings table, and
  handed to the app as its `JWT_SECRET` setting (root-only `app.env`).
- **Settings and state** (`internal/office`): `office.settings` in the
  settings table; migration `0050_office.sql`: `office_sessions` (one
  version of one file open under a document key; its `location`, the share
  id or `~home:<principal>` because every person's home is their own; the
  version on disk it expects; who the Document Server last listed and when),
  `office_participants` (each opening: a random id the Document
  Server reports back as the user id, the HardlineOS account or share link, the
  display name, edit or view, the client address, when last listed and when
  they left), `office_callbacks` (callbacks acted on), and
  `share_links.access`.
- **Opening** (`POST /office/open`, `Service.Open`). The file is checked as
  the person (`files.Access.Stat`): a format the editor opens, not too big;
  edit only if they may write it, the format saves and fewer than 20 people
  are editing (counted from the Document Server's status-1 callbacks), else
  view with the reason. People opening a file while its session is open get
  its key (co-editing); a session nobody is in is closed when the file
  changed. At most 5 people edit through one share link and 30 openings come
  from one address in 10 minutes. The key is an HMAC of location, path,
  size, mtime and a nonce under a
  key derived from the secret. The config (document URL, callback URL,
  user id and display name, mode, permissions, customization) is signed
  (HS256, 15-minute `exp`). The desktop gets
  `https://<host>:44250/s/-/office/editor?t=<ticket>`: a one-minute
  single-use ticket bound to the desktop session (its cookie, sent to the
  same host on another port, must match); the editor page is served there
  with the config, a gate cookie and a CSP allowing only its own scripts and
  frames and framing only by the desktop's origin.
- **Proxy** (`office.Proxy`). Only the editor's paths under `/s/-/ds/`
  (an allowlist: `/web-apps/`, `/sdkjs/`, `/fonts/`, `/doc/`,
  `/cache/files/`, `/upload/`, `/downloadfile/`, `/printfile/`,
  `/dictionaries/`, `/downloadas/`, `/savefile/`, after an optional version
  segment, checked on the escaped path with encoded slashes, backslashes and
  dots, double slashes and unclean paths refused) go to the Document Server,
  exactly as checked, with the prefix stripped and `X-Forwarded-Host:
  <host>/s/-/ds` (OnlyOffice's virtual-path setup), only with a valid gate
  cookie (HMAC over host and expiry, 12 h, per-process key), never with
  HardlineOS's cookies or Authorization, and with Set-Cookie and framing
  headers replaced (`frame-ancestors 'self'`). Files from the cache and
  uploads are attachments with a `sandbox` CSP when opened as a page. It's served on the
  office origin and, through the app gateway, on `files.<base>`; on the
  desktop's own origin `/s/-/ds/` is a 404, so the Document Server's scripts
  never run there.
- **Internal listener** (`office.InternalHandler`, plain HTTP on the
  docker0 address, port 44251): only the Document Server container's
  address; refused callbacks audited at most 20 a minute;
  `GET /office/file/<token>`: a 256-bit token made for one participant of
  one session, 15 minutes, one completed transfer, read as that participant
  (`Identity`) through `files.Access.Open`; `POST /office/callback/<key>`.
- **Callbacks** (`ParseCallback`, `HandleCallback`). The JWT (header or
  body) must verify (HS256 only, no other header fields, `exp` required, at
  most an hour old); its payload, not the unsigned body, is used; its key
  must be the URL's and a known session's. Status 1 records who's in it
  (known participant ids only), 4 closes, 3/7 are recorded, 2 and 6 save.
  A save names a participant (`users[0]`, the last editor) who opened it
  for editing, whom the Document Server listed and who is in the document or
  left at most 30 minutes ago, in a session it reported on within a day;
  its `filetype` is one the editor writes for that kind of document;
  `Identity` re-checks them (and their folder must be the session's) (account enabled and in the domain;
  a link not revoked or expired, still `edit`, still containing the file,
  its creator still valid), then `Stat(...).Writable` and `OpenWrite` as
  them; the URL must name the Document Server's file cache (`/cache/files/`
  on its internal address or on a public base the proxy served, checked as
  written and decoded) and is fetched only from its address (no proxy,
  no redirects), at most the size limit, into `.hardyos-upload-<id>` and
  renamed over the file (or, when the file changed outside the editor or is
  gone, next to it as "name (edited by X date).ext"). A callback already
  handled is acknowledged and not written again; a new save after the
  session closed is refused. Refusals answer `{"error":1}` so the Document
  Server keeps the edits as a forgotten file. Saves are audited as
  `files.write` by the person (or "link #N of creator (visitor: name)").
- **Putting people out.** A JWT-signed `drop` to the command service
  (`/coauthoring/CommandService.ashx` on the internal address) ends a
  participant's editing: when their link is turned off, their account is
  turned off, deleted or gone from the domain, when a status-1 callback lists
  someone who fails the re-check, and from a sweep every minute, which also
  closes sessions nobody has been in for 30 minutes or the Document Server
  hasn't reported on for a day. Audited as `office.drop`.
- **Share links**: `access` view or edit (edit only for files the editor
  saves, and folders; chosen explicitly). `/s/<token>/office` asks the
  visitor's name, then serves the editor on the office origin (a redirect
  from the desktop's address) or on `files.<base>`; participants of kind
  `link` read and write as the link's creator.
- **Ports.** 44250 and 44251, like every fixed port of HardlineOS's own
  listeners (app gateway 44200, replication 44400), are in `internal/ports`,
  with the registered ranges (`ports.Ranges`: app windows 44300-44399, live
  migration 49152-49215); its tests refuse duplicates and any overlap
  between a fixed port and a range or between two ranges, and no app may
  publish a port of a range (decision 510).
- **Notes** is web only: Markdown files through `/files/*` as the person
  (list, download, chunked upload with overwrite after a stat check),
  rendered by a React-element Markdown renderer without HTML.
## Photos (Immich)

Phase 7 part C (decisions 270-284, security review 285-296; user guide
`docs/photos.md`). The desktop's Photos is the catalog's Immich app,
configured by hardyd through Immich's own API. Root does two new named
things: `shares.links` (list a share's links leading out of it) and an
app's manifest-declared backup dump (`apps.Manager.PreBackup`, run by
cloud backups).

```
 phone / browser ──https──► immich.<base> (NetBird proxy, public, nothing in front)
        │                        └─► app gateway (HardlineOS sign-in off) ─► 127.0.0.1:<web port> immich-server
        │ OAuth (code + PKCE)                                                │  ▲
        └────────► sso.<base> ── hardyd's OIDC provider ◄── discovery/token ─┘  │ API key (x-api-key)
                                     │ client "photos-immich" (Clients.Ensure)    │
 hardyd: photos.sync job ────────────┴─ Immich API on 127.0.0.1 ─────────────────┘
        │ apps.status / apps.services / apps.pull / apps.reconfigure / apps.up, devices.inventory (hardyd-priv)
```

- **Package** (`apps/catalog/immich`, 3.3.5.1). Every image pinned by
  digest; every service as the app's user; the web port published on
  `127.0.0.1` only (the window proxy and the app gateway are the only ways
  in, and both run `filterAppRequest`); `PHOTOS` (write, `/data`),
  `EXISTING`, `EXISTING_2`, `EXISTING_3` (read, `/mnt/existing*`) and
  `FAMILY` (read, `/mnt/family`). Machine learning: the CPU service always,
  plus `-cuda`, `-openvino` and `-rocm` services with
  `deploy.replicas: ${ML_*_REPLICAS}` (0 by default) and
  `pull_policy: never`. Those are **managed settings**
  (`Setting.Managed`): hidden from the install form and the settings
  screen, checked like any other, kept across updates, and reset to their
  default by an update whose options no longer include the old value.
  `ServiceImage.Idle` marks services with 0 replicas: installs and updates
  don't download them, and Compose doesn't either (`pull_policy`).
  `/dev/kfd` (ROCm) needs its own `rocm` permission (grant `gpu.rocm`)
  next to `gpu`, and is dropped like `/dev/dri` when the server has none.
  `backup.dump` runs `pg_dump` into `db-dump/` before a cloud backup.
- **`internal/photos`** (hardyd, unprivileged): `Settings` (Normalize),
  `ChooseML` (GPUs from the devices inventory, `runtime.GOARCH`),
  `RedirectURIs`, `Apply` (merges HardlineOS's part of Immich's system config
  into the current one: OAuth, password login, storage template, ML
  URLs, library scan, DB dumps, external domain; everything else is left
  as Immich's administrators set it; `user.deleteDelay` at least 30 days),
  an `Immich` API client (bounded bodies, no redirects, 127.0.0.1 only),
  `Reconciler.EnsureAdmin` (first, before anything slow; another
  administrator on an Immich installed with new data,
  `apps.new_data.immich`, is `ErrUnexpectedAdmin`: status incident,
  critical alert `security.photos`), `Reconciler.Run` (family account by
  recorded id and partner-only key, config, the account guard in
  `accounts.go`, libraries keyed by the owner's subject with link
  exclusions, partners) and `Store` (migration `0060_photos.sql`:
  `photos_libraries` (with `subject`), `photos_accounts` (made/suspended
  by subject), `photos_partners`; settings rows `photos.settings`,
  `photos.status`, `photos.ml_applied`; `photos.immich` and
  `photos.oidc_client` sealed with secretbox purpose `photos`, bound to
  the row's name). `immichfake` is a test double of Immich's API.
- **Jobs** (`api/handlers_photos.go`): `photos.sync`, `photos.settings`,
  `photos.link`, locked `app:immich` with the app's own jobs. Changes are
  audited as HardlineOS's (`photos.sync`, `photos.account.*`,
  `photos.family.*`, `photos.incident`, `oidc.client.*`). `RunPhotos`
  starts a sync (a system job) after hardyd starts, after Immich's app
  jobs, `remote.*`, `vms.*`, `domain.*` and OIDC settings jobs, right
  after a user is changed or deleted or Immich's access list changes
  (`photosNudge`), every 6 hours, and when its 5-minute check finds HardlineOS
  not yet Immich's administrator, a change in accounts/roles/groups/access
  (`photosAccessPrint`), an accelerated ML service down while its GPU is
  back with the server, or a new OAuth-linked Immich account.
- **Accounts** (`photos/accounts.go`, decision 285): accounts are only
  ever found by sign-in subject. Every person who may use Immich gets an
  account made ahead (`photos_accounts.made`) holding their address;
  other unlinked accounts holding a HardlineOS address are renamed
  `unlinked-<id>@hardyos.invalid`; linked accounts' addresses and
  administrator flags are put back to HardlineOS's and their passwords
  rotated while Immich's passwords are off; accounts of people who may no
  longer use Photos are suspended (address `suspended-<id>@…`, random
  password, not admin, soft-deleted) and restored when they may again.
  Service accounts use `@service.hardyos.invalid`, placeholders
  `@local.hardyos.invalid` (HardlineOS accounts only).
- **Request filter** (`api/appfilter.go`): for `immich`, the window proxy
  and the app gateway answer 403 to `PUT /api/users/me` setting `email` or
  `password` (or a body they can't read), `POST /api/oauth/unlink` and
  `POST /api/auth/admin-sign-up`, matching paths as Express would
  (case, slashes, dot segments, percent-encoding, method overrides).
- **Links** (decision 286): `shares.links` walks a share without
  following links (5 million entries, 10 minutes) and lists links whose
  target is absolute, missing or outside the share; libraries on it get
  them as exclusion patterns, or aren't made (more than 200, truncated,
  unchecked). SFTP refuses `symlink` and `hardlink` requests.
- **Sign-in.** Only with the issuer `https://sso.<base>` (Immich's
  server checks the provider's certificate). The managed client's
  redirect URIs: `/auth/login` and `/user-settings` on the published
  origin and the window proxy's origin, plus
  `/api/oauth/mobile-redirect` on the published origin (Immich's mobile
  override; the provider takes https only, exact matches). Scope
  `hardyos_photos`, allowed only for the `photos-immich` client, adds
  `hardyos_photos_role`, `hardyos_storage_label` (reserved names prefixed
  `u-`) and, for HardlineOS's own accounts only, a placeholder `email`
  (`<label>@local.hardyos.invalid`) to the ID token and userinfo.
  `oidc.Config.ManagedAccess` lets the client's owner refuse a person at
  sign-in and refresh: Photos allows the app's access list.
  `oidc.Config.ConfirmRedirect` makes sign-ins to Immich's mobile redirect
  always show a confirmation page (never silent, not with prompt=none).
  `Provider.ProfileFor` gives the same subject/email/label for accounts
  made ahead of a first sign-in.
- **Machine learning.** `apps.reconfigure` with the managed settings
  (after `apps.pull` of the chosen service), then `apps.up`; Immich's ML
  URLs list the accelerated service first and the CPU one as fallback.
- **Publishing.** Phones need Immich published without a sign-in in front
  (gateway HardlineOS sign-in off; NetBird SSO off): the Control Panel button
  uses the existing `PUT /apps/immich/publish` (public, auth none,
  `confirmOpen`), audited as before.
- **Web.** `apps/photos/PhotosApp` (the dock's Photos: `GET /photos`, then
  `AppFrameView` for the app, with a "sign in in a tab" bar while SSO is on)
  and Control Panel › Photos (`control-panel/Photos.tsx`).
- **Tests.** `internal/photos` (settings, ML choice, redirect URIs, config
  merge, sealing, reconciliation against `immichfake`: address takeover,
  access following HardlineOS, rehoming, link exclusions, family account by
  id, incidents), `internal/apps` (`immich_test.go`: digests, idle
  services, 127.0.0.1 port, read-only mounts, managed settings, rocm,
  backup dump), `internal/shares` (link scan), `internal/oidc`
  (`photos_test.go`: claims, scope only for Photos, ManagedAccess,
  confirmation), `internal/api` (`photos_test.go`, `appfilter_test.go`),
  `internal/cloudbackup` (the dump before the snapshot) and CI's
  **Photos (Immich)** job: the real Immich 3.3.5 with HardlineOS's provider
  (`TestImmichIntegration`: links followed and excluded, suspension ends
  sessions, restore, the package's `pg_dump`).

## S3 storage (RustFS)

User guide: [s3.md](s3.md); plan `docs/plans/s3.md`; decisions 580-589.

```
 S3 client ──https :44700 (home, NetBird)──────────┐
 S3 client ──https s3.<base> (hostnames, home)─────┤   hardyd S3 front: signed requests only,
 S3 client ──NetBird proxy ─► app gateway (public)─┤   per-address limits, Host kept, cookies dropped
                                                   ▼
 desktop ──/api/v1/s3 (as the person's IAM user)──► RustFS 127.0.0.1:44701 (hardyos-s3, sandboxed)
 hardyd ──admin API (root account, IAM, quotas)───►        │
                                                           ▼
 hardyd-priv: s3.apply/stop/status/manifest/snapshot*/rollback      <pool>/s3: data/ (RustFS) + hardyos/manifest.json
```

- **Root** (`internal/s3/root.go`, ops in `priv/s3_ops.go`): makes
  `<pool>/s3` (`org.hardyos:s3=1`, refquota = the administrator's limit),
  `data/` (owner `hardyos-s3`, 0700) and `hardyos/` (root, 0700); writes
  `/run/hardyos-s3/rustfs.env` (no secrets), the root account as two
  credential files (0600, `LoadCredential`) and the unit's drop-in binding
  only `data/` into an empty read-only `/mnt`; starts or restarts
  `hardyos-rustfs.service` only when something changed; remembers the setup
  (`/var/lib/hardyos/root/s3.json`) and starts again once the pool is
  mounted (`OnStart`). Rollback and restores replace the whole dataset,
  keeping the previous one as `<pool>/s3-before-<time>`, and leave RustFS
  stopped (`held`, `s3.json.held`; `OnStart` doesn't start it either) until
  hardyd applies the setup again.
- **hardyd** (`internal/s3/manage`): settings (`s3.settings`), the sealed
  root account (`s3.root`) and records (migration `0210_s3.sql`: `s3_users`
  with each IAM user's sealed secret and limit, `s3_buckets`, `s3_shares`,
  `s3_keys`; `0211_s3_suspended.sql`: suspended domain accounts and the
  trigger that deletes shares made to a deleted account's name).
  `Reconcile` every 30 seconds keeps RustFS's IAM users, policies, statuses
  and service accounts equal to the records: records lost with the
  database are first made again from the manifest (ids, principals,
  limits, key names), unknown IAM users and service accounts are always
  removed, and only behind the guard are records of what RustFS lost
  dropped; it divides quotas and writes the manifest. A pass that brought
  every user and key in step sets `Ready`; `Apply` clears it. `Resume`
  (apply, then reconcile) runs when root reports `held`, after the
  rollback job and as soon as a cloud or replication restore job ends.
  `Sync` does one account at once (turned off, deleted, signed out, gone
  from the domain, purged). Policies come from `s3.PolicyFor` (an allow
  list, ending with explicit denies of `admin:*` and `sts:*`).
- **API** (`api/handlers_s3.go`): `/api/v1/s3/*`; every change is an
  `s3.*` job (locked `s3`) that the request waits for, audited with its
  outcome; uploads are multipart through hardyd; share links are presigned
  with the person's IAM user.
- **Front** (`api/s3front.go`): the 44700 listener (home only), the
  `s3.<base>` host route (home only) and the gateway's `publish.S3Key`
  route (public); closed until `Ready`; `s3.SignedRequest` and
  `s3.FrontPath` (bucket and object paths only, no STS) before anything
  reaches RustFS; per-address rate, in-flight and connection caps and an
  LRU-capped limiter.
- **Backups**: cloud backup item `s3`, replication kind `s3`
  (`<pool>/s3-restores/<id>` while it comes back, never browsed),
  scheduled snapshots from `RunS3`.
- **Tests**: `internal/s3` and `internal/s3/manage` unit tests,
  `api/s3front_test.go`, `replica/s3_test.go`, vitest
  (`apps/s3/S3.test.tsx`) and CI's **S3 storage (RustFS)** job
  (`TestRustFSIntegration` against the pinned binary and the packaged unit
  on a file-backed pool).

## Cluster

Phase 8 (user guide: [cluster.md](cluster.md); design and the parts' split:
[plans/cluster.md](plans/cluster.md); decisions 320-359, security fixes and
integration 365-398). Part A, the
cluster core, is below; parts B (storage node) and C (placement, moves,
HA, fencing) add subsections.

### Packages

| Package | What | Runs in |
| --- | --- | --- |
| `internal/cluster` (contract.go) | Types and interfaces the parts share | everywhere |
| `internal/cluster` | `Core`: identity, signed commands, assertions, the 44500 listener (transport.go), paths, Raft (node.go), heartbeats and the quorum lease, join, relays | hardyd, witness |
| `internal/cluster/state` | The pure FSM and part A's appliers (members.go, witness.go); B and C add files | hardyd, witness |
| `internal/cluster/member` | hardyd's side: DB store (sealed identity, `cluster_join_codes`), jobs, address discovery, alerts, the witness script | hardyd |
| `internal/cluster/witness` | The witness runtime, its file store, the install script template | witness |
| `internal/cluster/clustertest` | In-memory network with cuttable links, memory store | tests |
| `api/handlers_cluster.go`, `api/clusterproxy.go` | Cluster routes, `/api/v1/nodes/{node}/...`, relay target, merged events, remote app windows | hardyd |
| `cmd/hardyos-witness` | The witness binary | VPS |

The state package imports the contract; the core can't import the state
package back, so the core drives the FSM through `cluster.StateMachine`
and hardyd and the witness hand it `state.New()`.

### The replicated state and the signed log

- `hashicorp/raft` v1.7.3 with `raft-boltdb/v2` and a file snapshot store
  in `/var/lib/hardyos/cluster/raft` (hardyd's; the witness's in its systemd
  state directory). Pre-vote on. Raft server ids and addresses are node
  ids; the stream layer resolves them to a path.
- A log entry is a `SignedCommand`: the canonical JSON of a `Command`
  (type, cluster, proposer, sequence, actor, time, body) and the
  proposer's ES256 signature. Members' public keys are in the state
  (`Node.PublicKey`, pin = its SHA-256); `cluster.create` carries its
  creator's key. At apply every node checks, in order: decodable entry;
  for the right cluster; proposer is a member; signature; known type
  (unknown: the FSM halts, the node stops taking part and raises a
  critical alert); sequence greater than the proposer's last; signer role;
  then the applier on a copy of the state. A validly signed but refused
  entry still uses up its sequence number, so it can't be replayed once its
  preconditions would hold. Refusals are deterministic no-ops everywhere.
- `Propose` serializes this node's proposals, persists the next sequence
  number before signing, and hands the entry to the leader (`POST
  /cluster/v1/propose`; the leader accepts only commands the calling
  member signed itself). It is resent only when it surely wasn't appended.
- A restarted node reaches its peers before Raft has replayed the log: the
  members are saved in the membership record (`cluster.info`) after every
  membership change.

### The listener on 44500

TLS 1.3, client certificates requested and checked per protocol against
the pins in the state (a joining node's first connections use the members
its join answer listed). ALPN:

| Protocol | Use | Who |
| --- | --- | --- |
| `hardyos-raft/1` | Raft's stream layer | members (any state) |
| `hardyos-peer/1` | HTTP/2 peer API: ping, propose, heartbeat, health, status, join; parts B/C register theirs | per path: `Handle` = unfenced HardlineOS members, `AllowFenced`, the witness only where part A allows it, non-members only `POST /join` |
| `hardyos-relay/1` | HTTP/1.1: forwarded desktop requests, WebSockets, app windows | unfenced HardlineOS members |
| `hardyos-migrate/1` | part C's live migration relay | compute members |
| `http/1.1` (no certificate) | `GET /cluster/v1/witness/binary` only, only while a witness code is open | the install script's curl, which pins the member's key |

Paths: each member is probed on every shared path (LAN, storage network,
NetBird; the witness NetBird only) every second over a kept-alive HTTP/2
connection per path; the path in use is left after 3 misses and a better
one is taken back after 10 good probes. A switch closes the outgoing Raft
and peer connections to that node so they redial on the new path. A
live-migration connection is never dialled over NetBird.

### Liveness

Heartbeats every `Timings.Heartbeat` to the leader, which answers only
after `VerifyLeader` (cached for the leader lease) and records when it last
heard each node; a node is quorate until send time + Q of its last answered
heartbeat. A new leader starts every node's clock at its election. The
leader reconciles Raft's configuration with the state: new members join as
non-voters, removed ones leave, and voter changes (promotion after
`member.ready`, maintenance, the witness when the HardlineOS voter count is
even) happen only when every current voter has been heard since the
election and within the suspect time. Nothing is removed because it is
unreachable. A witness that leads transfers leadership at once.

### The cluster desktop

`/api/v1/nodes/{node}/<path>` on the entry node is the same handler for
itself and otherwise a relay request: cookies, `Authorization`, `Origin`
and forwarding headers dropped; `X-Hardyos-Cluster-Assertion` added (ES256
compact JWS: issuer, audience, principal, session hash, 60 s, nonce,
request hash over method, path, query and the body's SHA-256; bodies above
8 MiB are spooled to a temporary file to be hashed). Sign-in, setup, the
installer, health and the proxy itself are never forwarded. The target
(`clusterproxy.go` relay handler) checks the TLS peer is the issuer, the
signature with the issuer's key from the state, audience, freshness (5 s
skew), the nonce (2 minutes) and the request hash, then authorizes: domain
accounts by name and SID against its own directory (recorded like a domain
sign-in), administrators of any member as a synthetic administrator
`alice (via c1)` (never forwarded again), local non-admins refused. The
request then runs through the normal API handler with that user;
state-changing ones are also audited as `cluster.proxied`. `Set-Cookie`
never comes back. WebSocket upgrades are relayed byte for byte after the
same checks (the entry checks the Origin) and closed within 15 s of the
session ending. `/cluster/events` merges this node's event stream with
every member's (relayed as the person), each tagged with its node.

App windows of apps on other members: `POST /nodes/{node}/apps/{id}/open`
makes a window proxy listener on the entry node keyed `~<node>.<app>`
whose upstream is a relay to `/cluster/v1/window/{app}/...` on the owner;
the entry's desktop session and token rules apply as for local apps, and
the owner checks the app's access list for the asserted person on every
request.

### Root operations

Part A adds only `cluster.status` (read-only: boot id, watchdog devices,
the state directory's owner). Raft's files are hardyd's.

### Storage node and storage clients (part B)

The storage role and the compute nodes' storage clients
(`docs/plans/cluster.md` sections 5 and 6.1; decisions 323, 340-349). One
HardlineOS server holds the pool; compute servers use its zvols over iSCSI (VM
disks, and apps in block mode) and its datasets over NFSv4.2 (VM state, apps
in NFS mode, cluster shared folders). Snapshots, backups and replication stay
on the storage server.

**Who decides what.** Only the applied, signed cluster state says which node
may reach which workload's storage (`Grant`s, fences, cluster shares).
hardyd's storage agent on the storage node (`internal/cluster/storagesvc`)
builds a desired configuration from it (`BuildDesired`: nothing from requests)
and hands it to hardyd-priv; root validates it again and checks every dataset
itself (`internal/cluster/san`). Then the agent acknowledges in the log
(`storage.applied`, `storage.fenced`, `storage.unfenced`), and a compute node
attaches only a grant that names it at its generation and is acknowledged
(`storagesvc.CheckGrant`; decision 326).

**Storage node, root side** (`internal/cluster/san`, `priv/san_ops.go`):

- **LIO through configfs** (`/sys/kernel/config/target`), reconciled from
  root's own state file `/var/lib/hardyos/root/cluster/san.json` at boot and on
  every change; `targetcli` is only for diagnostics, there is no
  `saveconfig.json`. HardlineOS's backstores live in their own HBA
  (`core/iblock_77`) and its targets start with its IQN prefix, so objects made
  by hand are never touched.
- **One target per compute node** (`iqn.2026-11.net.hardynetworks:hardyos.<cluster8>.<node>`),
  TPG 1 on the storage portal(s) only, `authentication=1`,
  `generate_node_acls=0`, exactly one ACL (the node's initiator) with mutual
  CHAP. SendTargets discovery is closed (random credentials nobody has):
  compute nodes are told their target.
- **LUNs**: backstore `hcv_<vm>_<disk>` / `hca_<app>_block` on
  `/dev/zvol/...`; unit serial from SHA-256 of the cluster id and the zvol's
  GUID, so the WWN (`wwn-0x6001405…`) never changes; `emulate_tpu=1`, write
  cache per the zvol's `sync`. Cluster zvols carry `org.hardyos:role=cluster`
  and the owner's id, and `volmode=dev` (the storage node never scans guest
  partitions). A LUN is in one target, two only for a live-migration grant
  (`Desired.Validate`).
- **Fences** (`san.fence {node, epoch, confirm}`): recorded first, then the
  target is disabled (sessions dropped), everything unmapped, the node's
  address removed from every export, its NFSv4 clients expired and its address
  dropped by the firewall. Until `san.unfence` with the same epoch, no
  `san.apply`, export or firewall change can give the node anything back, and
  it can't get its CHAP secrets. A desired state from an older Raft index than
  the applied one is refused.
- **NFS** (`internal/nfs/cluster.go`): `/etc/exports.d/hardyos-cluster.exports`,
  VM state and app data to the owner's storage address only
  (`no_root_squash`), cluster shares to every active compute node
  (`root_squash`), `fsid` derived from the dataset's GUID; paths and GUIDs are
  read by root from ZFS, never taken from hardyd. NFSv4 lease and grace times
  15 s (`/etc/nfs.conf.d/hardyos-cluster.conf`). The LAN shares' manager keeps
  nfsd running while cluster exports exist.
- **Firewall** (`/etc/hardyos/cluster-storage.nft`, table
  `hardyos_cluster_storage`): storage-subnet sources arriving on any other
  interface are dropped, iSCSI only on the storage interface, fenced
  addresses dropped before members are accepted, 2049/3260 on the storage
  interface only from members. On compute nodes the live-migration range
  49152-49215 is open only to members' storage addresses.
- **Volumes and datasets** (`san.volume.*`, `san.dataset.*`,
  `san.snapshot.*`, `san.app.migrate`): only under `<pool>/vms/<id>` and
  `<pool>/apps/<id>`, destroy and rollback with typed confirmation and refused
  while anything of the workload is mapped or exported.

**Compute node, root side** (`internal/cluster/sanclient`,
`priv/sanclient_ops.go`): open-iscsi with `node.startup = manual` (a fenced
node never logs in at boot), node records written by root as 0600 files with
the CHAP secrets (never `iscsiadm -o update`), replacement timeout 15 s,
NOP-Outs every 5 s; devices found by WWN; optional multipath with an allow
list (`find_multipaths strict`, `no_path_retry 3`); NFS mounts
`vers=4.2,hard,…,nosuid,nodev` (VM state `noexec`) at
`/mnt/hc/<pool>/{vms,apps,shares}/<id>`; block-mode app volumes mounted at the
same place. Before any login or mount, `ip route get` must show the storage
interface without a gateway, never NetBird. Attachments are recorded in
`/run/hardyos/cluster/attached.json`, which the engines' cluster backends read
(`VMBackend`, `AppBackend`, `ShareResolver`; part C wires them in).

**hardyd** (`internal/cluster/storagesvc`, `api/handlers_cluster_storage.go`):
`StorageService` runs on the storage node (forwarded over the peer API from
any member), audited there as `person (via node)`; the storage agent; the
compute attacher (fetches its own CHAP secrets from the storage node, which
hands a node only its own, seals them with purpose `cluster`); freeze and dump
forwarding (the storage node asks a running VM's owner to freeze its guest,
with an automatic thaw after 60 s, and a running app's owner to run its backup
dump, before snapshotting); rollbacks and data-mode switches done offline on
the storage node (the owner detaches, the agent holds the workload out of LIO
and the exports). The Cluster app's Storage page
(`web/apps/shell/src/apps/cluster/storage`) shows the storage server, per-node
status, targets and exports with drift, cluster shares, snapshots and data
modes, and the storage network step of the create and join wizards.

**App data mode** (decision 341): NFS folder or block volume (a zvol LUN with
ext4 or xfs, exclusive to the app's node). Apps that keep a database default to
block: the manifest's `storage.database` or `storage.mode`, or a known
database image in the compose file (`apps.DefaultStorageMode`). The admin can
switch a stopped app (a job, typed confirmation, a snapshot of the source
first; `storage.layout` commits the new layout and bumps the generation).

**Storage network** (`internal/network/storagenet.go`, decision 343): a
dedicated port (fastest first), a VLAN on the LAN port, or the LAN itself
(warned against); static private IPv4 address without gateway, in the
cluster's subnet; jumbo frames offered on physical ports of 1 Gb/s and up.
Applied as a normal network change (kept only when confirmed, else rolled
back).

Tests: configfs rendering against `san.FakeFS` (which refuses what configfs
refuses: creating attributes, removing busy objects, changing an exported
LUN's serial), root's fences against later requests, exports, nft rules, node
records and command lines, attachments, appliers, the desired-state builder
and the agent's order; `TestClusterStorageIntegration`
(`HARDYOS_CLUSTER_INTEGRATION=1`, CI's **Cluster (namespaces)** job) runs real
LIO on a file-backed pool with initiators in network namespaces (their own
iscsid and `/etc/iscsi`), a fence under I/O, and NFS mounts from the
namespaces; it skips with the reason when the kernel lacks the target modules.

### Placement, moves, HA and fencing (part C)

The plan is `docs/plans/cluster.md` sections 6.3-7.6; decisions 350-359.

- **State** (`internal/cluster/state/placement.go`, `fence.go`): pure appliers
  for `workload.*`, `placement.*`, `move.*`, `ha.policy`, `ha.watchdog`,
  `cluster.cpubaseline`, `node.dead/isolated/rejoin`. Every owner or grant
  change raises the generation; owner changes need a stopped report, a
  confirmed fence, or a live migration's collapse (decision 350).
  `state.MayRun` is the single check before a node runs anything;
  `state.ValidateTimings` bounds the timings (decision 353).
- **Placement** (`internal/cluster/placement`): filters active, quorate,
  storage-reachable compute nodes with the bridges/VLANs, memory (never
  overcommitted), CPU model and HA watchdog a workload needs; scores preferred
  nodes, anti-affinity, least committed memory; returns reasons.
- **Node** (hardyd, `internal/cluster/runtime`, `fence`): the reconciler
  stops stale workloads and starts placed ones through hardyd-priv's
  `vms.cluster.*` / `apps.cluster.*` ops, which refuse any generation other
  than the attachment's; the fence agent arms the watchdog for HA workloads
  and self-fences on lease loss or `node.dead/isolated`; root's feeder pets
  `/dev/watchdog0` only within hardyd's deadline (decision 356); the
  pre-puller keeps HA apps' images (decision 355).
- **Leader** (`internal/cluster/ha`): detection, isolation, recovery only
  after the storage fence, pending/relocation, LAN evacuation, fail back
  (decision 359). `ha.Service` wires everything and backs
  `/api/v1/cluster/ha`, `/cluster/workloads/{kind}/{id}/{ha,request}`,
  `/cluster/moves[/candidates|/drain]`.
- **Moves** (`internal/cluster/moves`): offline (stop on A, report, hand over,
  storage regrants, B attaches and starts) and live (two-node grant, both
  attach, destination admits, source sends over a relayed one-shot socket,
  grant collapses; failure keeps the VM on A). Passthrough VMs: offline only,
  to a node whose own `devices.check` passes, confirmed (decision 354).
  Peer API steps under `/cluster/v1/moves/*`.
- **Live migration channel** (decision 351): `hardyos-migrate` user, polkit
  access driver with per-migration rules, `packaging/libvirt/hooks/qemu` →
  `hardyd-priv libvirt-hook` → `vms.migrate.check`. Cluster VMs render with
  `cache=none`, `error_policy=stop`, their LUN by WWN and the cluster CPU
  baseline (`Spec.CPUModel`, chosen by `vms.ChooseBaseline`).
- **Publishing** (`internal/publish/cluster.go`): cluster apps' NetBird
  services are named after the cluster and follow the owner (decision 358).
- **Tests**: `clustertest` is an in-process cluster (real appliers, fake
  membership, storage node, runtimes, watchdogs, fake clock) that flags any
  moment two nodes could write one disk; the scenarios of section 7.4, moves
  with a real HTTP relay, a random-command property test of the appliers, the
  watchdog feeder against a fake device, and the XML check. Nothing touches a
  real watchdog, libvirt, disk or network.

### How the parts fit together

- **One live membership.** `member.Service` replaces its core when the
  server leaves a cluster (a new key and state machine), so parts B and C
  never hold a core: they get `member.Live`, which is `Membership`,
  `PeerClient` and `PeerMux` over the current core, adds their peer
  handlers and part C's migrate hook to every core before it starts, and
  re-subscribes `Subscribe` when the core changes.
- **Order in hardyd** (`cmd/hardyd/cluster_{a,b,c}.go`): the membership
  service is built before the job manager starts; part B's storage service
  and agent and part C's `ha.Service` are wired onto `member.Live`; the API
  routes are attached; then the core starts (`Init`, `Run`) and replays the
  log. The heartbeat's own report (`ha.HealthReporter`) carries part B's
  storage health and part C's running workloads; `ha.Announcer` records a
  compute server's hardware (CPUs, memory, KVM, bridge, watchdog kind) with
  `member.update`, which placement and HA eligibility read.
- **Every state machine knows every command.** Parts B's and C's appliers
  are in the state package's registry (like part A's), so members and the
  witness apply `storage.*`, `workload.*`, `placement.*`, `move.*`, `ha.*`
  and `node.*` from the first entry on; `cluster.timings` is checked with
  `state.ValidateTimings` on every node.
- **hardyd-priv** gives the VM and app engines part B's backends
  (`vms.Manager.Backend`, `apps.Manager.Backend`, `apps.Manager.ClusterShares`
  for cluster apps' shared folders) before they start.
- **Live migration's libvirt connection** goes over the cluster port's
  `hardyos-migrate/1` (`moves.ALPNStream` on the source, part A's transport
  hands it to `moves.Node.ServeMigrateConn` on the destination; never over
  NetBird).
- **End-to-end test** (`internal/cluster/e2e`, every `go test ./...`): a
  storage node, three compute nodes and the witness in one process with all
  three parts' real code (real Raft, TLS and signed log on an in-memory
  network; part B's real `san.Root` on a fake configfs and zfs; fake
  compute-side root operations that only attach what the storage node's
  configfs and exports really give them). It joins, provisions and places a
  VM and an app, moves the app offline, cuts a compute node off and checks
  that it fences itself, is declared dead, is fenced by the storage node
  and only then is its HA VM restarted elsewhere, with never two runners,
  never a LUN in two targets and never a start while another node can reach
  the disk.

### The cluster and Phase 9 (decisions 470-475)

- **VMs**: a live move is refused while an unattended install is pending,
  game streaming is published or a USB device was plugged in by hand; root
  refuses snapshot schedules, saved templates, streaming publishing and
  persisted USB hot-plug for VMs on cluster storage (`vms.perServer`).
- **Storage**: `san.NodeLocalApps` (`netbird-standby`, `roundcube`) are never
  cluster storage.
- **Cluster desktop**: streaming publishing and its password reveal are
  refused to administrators of other members; 2FA, hostnames and the NetBird
  standby were never in the allowlist. Relayed requests skip host routing
  and are never "home" for two-factor sign-in; the entry node's 2FA gate is
  re-applied to long relays.

### The local-network check (decisions 490-492)

`internal/cluster/netcheck`: each compute and storage server's `Monitor`
probes every other one every 30 s on the LAN and on the storage network
(`Prober`: a dial straight to the peer's address on that path through
`member.Live.DialPeer`, hardyos-peer/1, 5 small and one 64 KiB
`POST /cluster/v1/netcheck/probe`; the `Responder` answers a statement
signed under `hardyos-netcheck/1\n` with the nonce, the source and
destination it saw and its interface MTU). `Judge` turns one path's
measurements into OK and a reason (answered, left from and seen as this
server's path address, ≤ 5 ms, the large probe through, equal storage
MTUs); `Evaluate` judges every member's latest report (`GET
/cluster/v1/netcheck/report`, ≤ 2 minutes old) the same way; `Status(ctx,
src)` is that for a `Source` (the monitor; cached 5 s).
`ha.Service.NetCheck` feeds the Move dialog's candidates, the mover's live
moves (`Mover.LocalNetwork`) and `CheckHA` (turning HA on, in the handler
and its job). `GET /api/v1/cluster/netcheck` (`?fresh=1`: `POST
/cluster/v1/netcheck/run` on every member, at most every 10 s each); the
`cluster.netcheck` notification comes from hardyd's wiring
(`cmd/hardyd/cluster_netcheck.go`) when this server's own result changes
twice in a row.

### App windows from any member (decisions 493-495)

`api/clusterwindows.go`: `windowRouter` (the clusterAPI; a fake in tests)
answers where an app's window is: `placed` (a cluster app's owner) and
`route` (that, else the one other member listing the app in its peer
`GET /cluster/v1/windows`, cached 30 s), `check` (the owner's relayed
`windowcheck` as the person, with the web path in `X-Hardyos-Window-Path`)
and `transport` (a `remoteWindow` relaying as the window session's
person). `POST /apps/{id}/open` and the node proxy's `apps/{id}/open` open
a cluster app on its owner. Host routing (`hostnames.go`): a label that
isn't a local app goes to `route`; `bind` asks the owner before the code;
host sessions carry `remote` and `session()` only matches the current
route; `serveRemote` proxies through `transport` with the hostnames'
cookie handling. The owner's `serveWindow` sets `X-Forwarded-Proto/Host`,
rewrites the app's own redirects, and rechecks a relayed WebSocket every
15 s (`hijackWatch`). `GET /cluster/windows` merges each member's relayed
`windowlist` (filtered by its access list) for App Store › My apps.

## Hostnames (per-app origins)

User guide: [hostnames.md](hostnames.md); plan `docs/plans/hostnames.md`;
decisions 450-459.

```
 Browser ──https (SNI photos.<base>)──► hardyd :443 (every address)
              wildcard *.<base> from Let's Encrypt, self-signed for the rest
                 ├─ <desktop>.<base>  desktop, /__hardyos/bind
                 ├─ sso.<base>        sign-in provider only
                 ├─ files.<base>      /s/ share links only
                 ├─ office.<base>     office origin (was :44250)
                 ├─ mail.<base>       mail-app paths → hardyd, else webmail
                 ├─ photos.<base>     Immich
                 └─ <app>.<base>      127.0.0.1:<app's web port>
 hardyd ──ACME (x/crypto/acme)──► Let's Encrypt
 hardyd ──dns.acme.present/cleanup──► hardyd-priv ──► api.cloudflare.com
```

- **Token** (`priv/dns_ops.go`, `internal/cfdns`): root's only, sealed in
  `_hardyos-dns.json` in the keys folder with a root-only key; operations
  `dns.status`, `dns.token.set|verify|clear`, `dns.acme.present|cleanup`,
  `dns.record.set` (registered for the NetBird standby, decision 424). Fake Cloudflare
  for tests: `internal/cfdns/cftest`.
- **Certificate** (`internal/hostnames`): hardyd makes the key and CSR,
  answers DNS-01 through root, keeps `wildcard.pem` (key and chain, one
  atomically replaced file) in the TLS folder; `tlscert.Store.GetCertificate`
  serves it, only while the hostnames are active, for names one label
  under the base on the desktop listener, the window proxies, the office
  port and the app gateway. `RunHostnames` refreshes the state every 30 s
  and checks renewal every 12 h (30 days before expiry). Fake ACME server
  for tests: `internal/hostnames/acmetest`; both wired with real root ops in
  `internal/hostnames/hosttest`.
- **Routing** (`api/hostnames.go`): in `Server.ServeHTTP` before anything
  else, for requests that didn't come through the app gateway, only while
  hostnames are active (token, certificate, turned on, same base as Remote
  Access).
- **Sign-in**: the desktop-host bounce (`/__hardyos/bind` → app host
  `/__hardyos/callback`), sessions in the window proxy's table marked
  `host` (`__Host-hardyos_host`), rechecked like window sessions. The office
  editor's host session (`.office`) has no access list; the editor ticket
  must match its desktop session.
- **Old addresses**: window proxy ports and the office port redirect when
  reached by a name under the base; `/oidc/*` on the desktop host redirects
  to `sso.<base>`. Photos adds `https://photos.<base>` to Immich's redirect
  URIs.
- **Off**: names under the last known base other than the desktop's get
  "Hostnames are off" with `Clear-Site-Data`, never the desktop.
- **Cookies**: per app host, the cookie names its responses set are learned;
  request cookies another app host set (and this one never did) and names
  sent twice are dropped (cookie tossing, decision 450).
- **LAN DNS**: `domain.dns.hostnames` (root) keeps A records in the DC's DNS
  for the names root allows (HardlineOS's, the desktop's, apps with a web
  page in root's apps state; not wpad, isatap or directory computer/SPN
  names, checked with the directory helper's `names.taken`), its own list
  of records and zones in `hardyos-hostnames.json` in the DC's data folder.

## NetBird standby server

User guide: [netbird-standby.md](netbird-standby.md); plan
`docs/plans/netbird-standby.md`; decisions 420-429.

```
 VPS (vpn.<domain>)                          HardlineOS
 netbird-server + dashboard + traefik        hardyd-priv ── ssh (pinned host key, root's ed25519 key)
   ▲ forced command, user hardyos-standby  ◄──┘  verbs: status | snapshot | fence | unfence | restore (opt-in; restore armed on the VPS)
   │ sudo <root script> <verb> only               ▼
   │                                        keys/netbird-standby/snap-*.sealed (AES-256-GCM chunks)
   │                                              │ take-over: stage into the stopped app
 Cloudflare ◄── dns.record.set / dns.standby.restore (adopted name only)
                                            netbird-standby app :44620/:44621/:44622udp
                                            hardyos_nbstandby nft table: closed | open + output DNAT
                                            /etc/hosts: <name> → 127.0.77.1 while taken over
```

- **Root** (`internal/nbstandby/root.go`, ops `netbird.standby.*` in
  `priv/nbstandby_ops.go`): the VPS connection and the SSH key (seed sealed
  with `RootKeyFor(keys, "netbird-standby")`), up to 3 sealed snapshots,
  the take-over mode. `sync` pulls the snapshot tar through `Check` (entry
  allowlist, sizes, SQLite headers, manifest hashes, hostname, SQLite store)
  while sealing it; `stage` re-checks the sealed copy while writing it into
  the stopped catalog app's data folder (secrets folded into config.yaml,
  Traefik routes written for the hostname); `handback` sends the stopped
  standby's databases with their checksums to the restore verb; `network`
  opens the ports only while taken over.
- **DNS** (`priv/dns_ops.go`): `dns.record.set` registered; one adopted
  standby name (`dns.standby.preview|adopt|restore|forget`) inside the
  token's zone (adopted with the token pasted again), A/AAAA only during a
  take-over and only to the address bound when the name was adopted (with
  the VPS bound then; `dns.standby.rebind` with the token or `hardyctl
  netbird-standby rebind` on the console allows new values), originals
  restored on hand-back.
- **Storage** (`priv/storage_standby.go`): `<pool>/apps/netbird-standby` is
  never snapshotted (its part of a recursive snapshot is destroyed) and,
  while taken over, never rolled back or destroyed with a parent or pool.
- **hardyd** (`internal/nbstandby/service.go`, `api/handlers_nbstandby.go`):
  settings and history (`nbstandby_syncs`, migration 0130), the schedule
  and stale alerts (`RunNetBirdStandby`, which also renews the VPS's 2-hour
  fence every 20 minutes while taken over), take-over and hand-back as jobs
  over a `Backend` of root operations, undone step by step on failure.
- **VPS side** (`internal/nbstandby/script.go`): the script the
  administrator runs once; it never changes NetBird, only adds the user, its
  one key, the forced command, the root script, a sudo rule naming the
  exact verbs, the SQLite checker user `hardyos-sqlcheck` and a timer that
  ends expired fences.

## Data and state

- Control-plane state: SQLite on the pool (`tank/system`), with a nightly
  config export to the boot drive so a fresh install can restore settings.
- Resource history: `metrics.db` next to the database (not in settings
  backups).
- Web desktop assets: `/usr/share/hardyos/web`.
- Cloud backups: destinations (sealed) in `/var/lib/hardyos/root/cloudbackup`,
  tasks and runs in hardyd's database, restic's cache in
  `/var/cache/hardyos-restic`, snapshots mounted and restores staged under
  `/run/hardyos-backup` and `<pool>/hardyos-restore`.
- S3 storage: `<pool>/s3` (RustFS's objects and IAM state, HardlineOS's
  manifest); records in hardyd's database (`s3_*`); root's setup in
  `/var/lib/hardyos/root/s3.json`, the unit's settings in `/run/hardyos-s3`.
- Hostnames: the Cloudflare token sealed in
  `/var/lib/hardyos/keys/_hardyos-dns.json` (root's), the wildcard
  certificate in the TLS folder, issuance history in `hostname_certs`.
- NetBird standby: root's VPS key and sealed copies in
  `/var/lib/hardyos/keys/netbird-standby/` (not in settings backups), the
  staged state only in the app's data folder while taken over, sync
  history in `nbstandby_syncs`.
- OS: ZFS root with boot environments; each update installs into a new boot
  environment and falls back automatically if the health check fails.

## Build outputs

| Output | Built by | Contents |
| --- | --- | --- |
| `hardyos-core_<ver>_amd64.deb` | `make deb` (nfpm) | the three binaries, web desktop, systemd units |
| `hardyos-<ver>-amd64.iso` | `make iso` (live-build in Docker) | Debian 13 live system with OpenZFS and `hardyos-core` |

See the full plan in the "HardlineOS Core Plan" doc for phases and gates.
