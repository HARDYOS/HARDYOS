# NetBird standby server

Your NetBird network has one management server, on the VPS
(`vpn.hardynetworks.net` for Cade). If the VPS goes down, peers keep their
existing tunnels for a while but nothing new can connect, sign in or change.
HardlineOS can keep a **stopped copy** of that server and **take over** with one
click: it starts the copy, points the NetBird name at your home connection
in Cloudflare, and peers reconnect to it. When the VPS is healthy again you
**hand back**.

There is no automatic failover. NetBird has no multi-master: two live
management servers with diverging state would confuse peers, so a person
decides when HardlineOS takes over and when it gives NetBird back.

Control Panel › **NetBird Standby**, administrators only.

## What you need

- The VPS running NetBird's **current self-hosted layout**: the combined
  `netbirdio/netbird-server` container (management, signal, relay, STUN),
  the dashboard and Traefik, with the **SQLite** store (the quickstart's
  default). The VPS script refuses an older split layout (`management.json`,
  separate signal and coturn; migrate with NetBird's guide first) and a
  PostgreSQL store.
- A **Cloudflare token** saved in Control Panel › Hostnames, for the zone
  the NetBird name is in.
- **Router port forwards** to this server (HardlineOS can't change your router):

  | Protocol | Public port | To this server | For |
  | --- | --- | --- | --- |
  | TCP | 80 | 44620 | HTTP (redirects, Let's Encrypt) |
  | TCP | 443 | 44621 | management, signal, relay, dashboard |
  | UDP | 3478 | 44622 | STUN |

  The forwards can stay in place: HardlineOS drops traffic to those ports (and
  to the standby's containers) unless it has taken over.
- This server's **public IPv4 address** (and IPv6 if the NetBird name has an
  AAAA record). DNS can point the NetBird name only at this address, so
  changing it needs the name typed, and it can't change during a take-over.
  With a changing home address, update it here before a take-over.
- Docker's userland proxy left on (Debian's default): this server reaches
  its own standby through it during a take-over.

## Setting it up

1. **The VPS and this server.** Enter the NetBird server's name, the VPS's
   SSH address (its public name, or its NetBird address), the public
   address, how often to copy (default every 15 minutes) and the addresses
   HardlineOS connects from (its NetBird address by default; the VPS accepts
   the key only from them). Save: HardlineOS makes its own SSH key; only the
   system's root helper ever holds its private half.
2. **Set up the VPS.** Show or download the script and run it on the VPS as
   root:

   ```
   bash hardyos-standby.sh                   # HardlineOS may only read
   bash hardyos-standby.sh --allow-handback  # and may fence and hand back
   ```

   It adds the user `hardyos-standby` with exactly one key, HardlineOS's,
   restricted (`restrict`, `from=`) to a **forced command** that knows five
   verbs: `status`, `snapshot` and, only with `--allow-handback`, `fence`,
   `unfence` and `restore`. Each runs through sudo with exactly that word;
   nothing else can run on the VPS with HardlineOS's key. The script prints the
   fingerprint of the key it installed: compare it with
   `sudo hardyctl netbird-standby fingerprint` on this server's console.
   Paste the host key it prints back into step 1 (HardlineOS refuses any other
   host key). **Check the VPS** confirms the connection.
3. **Install the standby.** NetBird's own images (pinned by digest), the
   same as on the VPS. It is installed **stopped** and stays stopped.
4. **NetBird's name in Cloudflare.** Usually the NetBird name isn't under
   the Hostnames base (`vpn.hardynetworks.net` vs `home.hardynetworks.net`).
   **Look up** the name, check its records (they must be A/AAAA records
   pointing at the VPS), type the name and paste the Cloudflare token again
   to let HardlineOS manage exactly those records. HardlineOS remembers what they
   hold, to put them back on hand-back. It can't touch any other name in the
   zone, and it changes this one only during a take-over, only to this
   server's public address.

   Allowing the name also records the public address and the VPS (address,
   port, host key) as they are then. If any of them changes later, a
   take-over is refused until you confirm the new values: **Confirm the new
   values** with the Cloudflare token pasted again, or on this server's
   console:

   ```
   sudo hardyctl netbird-standby rebind
   ```

   The console has the other steps too, for when you don't trust the web
   page: `address <ipv4> [ipv6]`, `dns-preview <name>`, `adopt <name> <id>...`
   and `forget-dns`. Pasting the token into the page proves you hold it,
   but a compromised HardlineOS could read it as you paste; after a suspected
   compromise use the console and replace the token in Cloudflare.

From then on HardlineOS copies the VPS on schedule: the management database,
the embedded sign-in provider's database, activity events, `config.yaml`
(with its encryption key, relay secret and setup keys inside the database)
and Traefik's certificate for the NetBird name (never the Let's Encrypt
account key). The copies are encrypted at rest with a key
only the root helper has, kept in its own folder (not in settings
backups), the newest 3. The page shows the newest copy's age, size, the
VPS's NetBird version and peer count, and the history. A failed copy raises
a warning; no good copy for 3 intervals (at least interval + 1 hour) raises a
critical alert.

## Taking over

**Take over** (type the NetBird name):

1. HardlineOS tries one last copy and otherwise uses the newest saved one. If
   the VPS answers, the take-over stops unless you ticked that you mean it.
2. HardlineOS **fences** the VPS: it stops its NetBird server (needs
   `--allow-handback`). That must work when the VPS answers; when it's down
   it's tried anyway. A fence lasts 2 hours: HardlineOS renews it every 20
   minutes while it has taken over, and a timer on the VPS starts its
   server again once a fence runs out (if this server is offline that long,
   the VPS serves again on its old copy). Each fence is logged on the VPS
   and raises a notification here; at most 3 fences a day are allowed
   without a take-over.
3. The copy goes into the stopped standby, which starts.
4. Its ports open, and this server itself is pointed at the local standby
   (the name resolves to a local address and is forwarded to the standby),
   so HardlineOS's own NetBird client keeps working without the VPS or the
   router.
5. The name's A (and AAAA) record is set to this server's public address
   with a 60-second TTL.
6. HardlineOS watches peers reconnect (with Remote Access's NetBird token) and
   shows how many are connected.

Peers hold a long-lived gRPC connection to the management server: a lower
TTL alone doesn't move a connected peer, it reconnects (and resolves the
name again) when that connection drops. Fencing the VPS drops them at once;
if the VPS is unreachable they reconnect when their connection times out.

If a step fails before DNS changed, everything is undone (and the VPS
unfenced). The certificate
comes from the VPS's Traefik store; without one (or with an empty or
unreadable store), Traefik gets a new one once the name points here (TCP 443
must be forwarded).

If the VPS runs a newer NetBird than the standby, the page warns, and a
take-over needs an extra tick: the newer database may not open with the
older server. Update HardlineOS first when you can.

While taken over:

- Copying stops; settings, the public address, the DNS name, forgetting the
  standby or the Cloudflare token are refused, and the standby's app can't
  be updated, reconfigured, rolled back, restored or removed.
- If the VPS couldn't be fenced and comes back on its own, peers still
  connected to it stay there. **Split brain**: changes made on the VPS in
  that time are lost on hand-back.
- The standby's data isn't in cloud backups, replicas, app snapshots or
  Storage snapshots (its part of a recursive snapshot is removed), and
  Storage refuses rolling it back or destroying it, its pool or a parent.
- Published apps through NetBird's reverse proxy are not part of the
  standby (that proxy runs on the VPS); access over NetBird itself works.

## Handing back

When the VPS is healthy, first **arm** the hand-back on the VPS, as root:

```
hardyos-netbird-standby-root arm-restore 2h
```

(one hand-back within that time; add `--allow-new-admins` if the take-over
changed owners, admins, access tokens or sign-in settings on purpose; the
sign-in provider rotates its signing keys every few hours, so after a long
take-over this is usually needed: read the summary first). Then **Hand back** (type
the name, tick that the standby's state replaces the VPS's):

1. HardlineOS asks the VPS for its status; it must answer, be armed and run at
   least the standby's NetBird version.
2. The standby stops.
3. Its databases go to the VPS's `restore` verb, which checks them (types,
   checksums, that they descend from a snapshot the VPS served, SQLite
   integrity, run on copies as the unprivileged user `hardyos-sqlcheck`,
   with the tables and columns it reads required), refuses other NetBird
   accounts and, unless armed with `--allow-new-admins`, any new or changed
   owner or admin (role, blocked, service user), any new, moved or rehashed
   access token and any change to the sign-in provider's passwords, keys,
   connectors or clients, prints what's new, keeps a backup of its own databases in
   `/var/lib/hardyos-standby/root/before-handback-<time>` (newest 5), puts
   them in place (checked again against what was checked) and starts
   netbird-server. If the server doesn't stay up, it puts its own databases
   back by itself (and leaves the server stopped if it was fenced). HardlineOS keeps an encrypted
   copy of what it sent until the next good copy.
4. The name's records go back to exactly what they were (records someone
   changed by hand meanwhile are left alone).
5. The ports close, this server's local override goes, the staged state is
   removed from the app, and copying resumes.

If the VPS refuses, HardlineOS stops it again and starts the standby (the page
says plainly if two servers may be running). If DNS can't be put back, the
standby stays stopped and **Hand back** again only finishes.

**Don't send the standby's state** goes back without step 3: the VPS's
server is started again with its own state, and anything changed during
the take-over is lost.

## Security

- HardlineOS's SSH key never leaves the root helper; the VPS host key is pinned.
- The VPS accepts the key only for the forced command, from the configured
  addresses, with no shell, port forwarding or terminal; root on the VPS is
  reached only for the exact verbs. A hand-back also needs a person on the
  VPS to arm it, each time.
- Snapshots are checked entry by entry (names from a fixed list, regular
  files, size limits, SQLite headers, checksums, the expected hostname)
  before anything is kept or staged, and encrypted at rest.
- DNS: only the one adopted name (adopting needs the token pasted again),
  only A/AAAA records, only during a take-over, only the public address
  allowed with the name (and only while the VPS is the one allowed then);
  every other record in Cloudflare is out of reach.
- The VPS script is built only from checked values: the from= addresses
  are plain addresses or prefixes (never an IPv6 zone), and the key line is
  checked again before the script is made.
- Every change is an administrator's job and in the audit log
  (`netbird.standby.*`).

## Troubleshooting

- **"host key isn't the one saved"**: the VPS was reinstalled, or something
  is in between. Get its key on the VPS (`cat /etc/ssh/ssh_host_ed25519_key.pub`)
  and paste it again.
- **"refused"** from the VPS: run the script again (after a new key, or to
  add `--allow-handback`).
- **"isn't armed"** on hand-back: run `arm-restore` on the VPS (above).
- **Hand back refused for new admins/tokens/sign-in tables**: check the
  summary in the error (also in the VPS's log, `journalctl -t hardyos-standby`),
  then arm with `--allow-new-admins`.
- **"has no table" / "has no column"** on hand-back: the standby's NetBird
  database doesn't have what the VPS checks; the VPS refuses rather than
  guess. Update both sides to the same NetBird version.
- **Take over refused, "confirm again with the Cloudflare token"**: the
  public address or the VPS changed since the name was allowed (above).
- **"sqlite3 ... is too old"** when running the script: the VPS needs
  sqlite3 3.37 or newer (Debian 12, Ubuntu 22.04 and later have it).
- **The VPS's server started by itself during a take-over**: HardlineOS
  couldn't renew the fence for 2 hours (see its notifications); take over
  again or hand back.
- **Peers don't reconnect**: check the router forwards from outside
  (`nc -vz <public ip> 443`), that the name resolves to this server
  (`dig +short vpn.example.net`), and the app's logs in the App Store.
- **The VPS's own logs**: `journalctl -t sudo | grep hardyos` shows each
  verb HardlineOS ran.
