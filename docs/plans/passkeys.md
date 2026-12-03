# Passkeys and security keys (WebAuthn) — plan

Phase 10, branch `phase10/passkeys`, decisions 540-549, migration
`0190_passkeys.sql`. Builds on two-factor sign-in (decisions 440-449,
[totp.md](totp.md)), per-app hostnames and `sso.<base>` (450-459) and the
cluster's entry-node gate (475).

## 1. What a passkey is here

- **A second factor** wherever an authenticator code is one: the desktop's
  second step, the sign-in provider's code page (`sso.<base>` and `/oidc`),
  sign-in from outside, and forced enrollment of administrators (an
  administrator with only passkeys meets the rule; no grace deadline, no
  setup screen). `MFA.Active` = an authenticator app **or** a passkey; every
  policy check that used "TOTP enabled" uses it (requirement after the
  password, must-enroll, own passwords for WebDAV/mail/calendars, setup
  codes refused once active). The challenge's `step` stays `totp` ("a
  second factor"); a new `factors` list says which ones the account has.
- **Passwordless**, only when the owner turns it on for that passkey, and
  only if the authenticator verified the person (PIN, fingerprint, face) at
  registration and at that sign-in (UV flag). Then the sign-in counts as
  both factors (`mfa` on the session, amr `hwk user mfa`). Password +
  authenticator code keeps working.
- Recovery codes work for passkey-only accounts: the first passkey of an
  account without an authenticator app makes 10 recovery codes (shown once).

## 2. Library and storage

- `github.com/go-webauthn/webauthn` **v0.18.2** (pinned in go.mod): the
  ceremonies, attestation `none`, ES256/RS256/EdDSA verification, origin
  and RP ID hash checks, UV/UP flags, backup flags, counters.
- `user_webauthn`: credential id (unique), COSE public key, sign count,
  AAGUID, transports, attestation format, flags byte (UV/BE/BS at
  registration), RP ID, name, passwordless, created, last used (time and
  address), clone warning. Nothing secret exists on the server's side.
- `user_webauthn_handles`: a random 32-byte user handle per account, never
  the user id or name.
- `MFA.Reset` (admin reset, `hardyctl reset-2fa`) removes passkeys too.

## 3. Relying party and origins

- **RP ID = Remote Access's base domain** (`home.example.net`). One passkey
  then works on the desktop's own name `<desktop>.<base>` and on
  `sso.<base>`, at home (hostnames' wildcard certificate) and through
  NetBird's reverse proxy (its certificate). The RP ID can't be the desktop
  host: `sso.<base>` couldn't use it.
- **Origins accepted: exactly `https://<desktop>.<base>` and
  `https://sso.<base>`** (with the port when not 443). App hosts
  (`<app>.<base>`) are under the same RP ID, so a script there could ask the
  browser for an assertion; its origin is refused. Each ceremony remembers
  its origin and must be finished at the same one.
- WebAuthn needs a secure context and a trusted certificate: at home only
  while the hostnames are active for that base (wildcard served), through
  the gateway always. LAN IPs, bare hostnames (`https://nas`), the
  self-signed certificate and plain http get "passkeys work at
  https://<desktop>.<base>" and the authenticator app / recovery codes.
- While Remote Access has no base (turned off), the base the hostnames
  are active for is used, so turning Remote Access off doesn't break
  passkeys while the hostnames stay on.
- Base domain changed: old passkeys keep counting as a factor (the account
  still needs a second step) but don't work; the list shows their RP ID.
  Saving Remote Access with another base, or off without the hostnames
  keeping the base, answers 409 `passkeys_would_stop` with the accounts
  whose only working factors are passkeys (they keep recovery codes); the
  Remote Access page shows them and saves again with `acknowledgePasskeys`.
  `GET /auth/passkeys/impact?base=` previews it.

## 4. Cluster

- Passkeys are per server, like authenticators: each member keeps its own
  `user_webauthn` rows. The cluster desktop needs a sign-in on one entry
  server only (decision 475 re-applies its gate to relayed requests), so a
  passkey on the entry is enough for the whole cluster desktop; nothing
  changes for relayed requests (the session's `mfa` flag is what counts).
- Members sharing the base domain share the RP ID: the same phone can hold
  one passkey per member (different random user handles, so they never
  overwrite each other; the authenticator's list shows "Name · server").
  Syncing passkeys between members is not done (a member's database is its
  own; full trust would allow it, but a credential used on two members
  would trip the clone check). Documented. **Superseded** for domain
  accounts by [cluster-passkeys.md](cluster-passkeys.md) (decisions
  550-559): shared through the cluster's state under one base, every use
  committed through the log.

## 5. Desktop and provider

- Desktop API: `POST /auth/login` (202 adds `factors`, `passkey` options,
  `passkeyNote`), `/auth/login/passkey[/options]`,
  `/auth/login/enroll/passkey[/confirm]`, `/auth/passkey/options|login`
  (passwordless), `/auth/passkeys` (list, register + confirm with the
  password, rename, passwordless on with the password, remove with the
  password), `/users/{id}/passkeys` (admin list) and
  `/users/{id}/passkeys/remove` (admin, typed username, one or all, signs
  them out, audited). Forced-enrollment sessions may reach the passkey
  registration paths.
- Provider pages stay forms that post back; one script of the provider's
  own (`assets/passkey.js`, `script-src 'self'`, only on pages that offer a
  passkey) puts the browser's answer into a hidden field. Login page:
  "Sign in with a passkey" (passwordless); code page: "Use a passkey";
  setup page: "Use a passkey instead" (after the setup code from outside).

## 6. Security

- Challenges: 32 random bytes from the library, kept server-side only
  (`auth.Ceremonies`, in memory, 5 minutes, single use: taken on the first
  answer, right or wrong), bound to what started them (sign-in challenge,
  desktop session, provider request + browser) and to user, RP and origin.
  Passwordless ceremonies have their own store, started only by the
  passkey button (the provider's login page has a small form that posts
  `/login/passkey-start` and shows the page again with the options; page
  loads start nothing), 30 starts per address (IPv6 per /64) in 5 minutes
  on both paths, 10 waiting per address (the oldest is evicted), and a
  full store evicts its oldest instead of refusing.
- Keeping a second factor (admin turning TOTP off, removing a passkey)
  counts only passkeys that work: current RP ID, not clone-warned; none
  without a base domain. Check and change are one transaction under a
  per-account lock.
- Passwordless sign-ins record `last_login_at`. A domain account must
  still be the directory object recorded for its row (checked before any
  write; a passkey never re-anchors a name given to someone else), then
  its groups and role are refreshed; refused without a domain controller.
  A password sign-in that re-anchors a name removes the predecessor's
  passkeys and every other second factor in the re-anchoring transaction.
  Each passkey also keeps the anchor it was registered under (migration
  0191) and works only while it is still the account's.
- Leaving NetBird and, while Remote Access has no base, turning the
  hostnames off or changing their token warn the same way
  (`acknowledgePasskeys`). A lapsed hostnames certificate silently does
  the same until renewed.
- Replay: single-use challenges, and the counter is compare-and-set; a
  counter that doesn't go up (other than authenticators that always send 0)
  marks a clone warning, turns that passkey off, notifies administrators
  and the person, and is audited.
- Rate limits: second-factor passkey failures count per account and place
  (home one bucket, outside per address/IPv6 /64, 10 in 15 minutes) with a
  per-account cap from outside; they don't go into the 60-day code budget
  (a passkey can't be guessed). Passwordless failures count in the password
  sign-in's address buckets (decision 156 from outside).
- Audit: `auth.passkey.add|update|remove|use|clone_warning`,
  `users.passkey.remove`, plus the usual `auth.login` / `auth.2fa.enable`.
- Jobs: synchronous, audited, no job (decision 69's exception, as 449).

## 7. Tests

- Go: `internal/auth/webauthntest`, a small software authenticator
  (attestation none, ES256, counters, UV and user-handle switches), drives
  the real library: registration, second factor, replay, wrong origin
  (app host), wrong RP, other key, clone warning, passwordless with/without
  UV, rate limits, policy (admin passkey-only, recovery codes, reset). API
  tests cover the desktop flows, forced enrollment, passwordless, admin
  removal, the RP rules, and the provider pages through the real gateway.
- vitest: encoding helpers, wording, and the sign-in / Security flows with
  a stubbed `navigator.credentials`.
