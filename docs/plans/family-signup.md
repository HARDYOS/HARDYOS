# Family sign-up with administrator approval (phase 11)

Decisions 590-594. People ask for an account on the sign-in page; an
administrator approves or rejects; an approval sets everything up the way
an administrator-made account is set up.

## Plan

1. **Requests** (`internal/signup`): checks (usernames, reserved and
   look-alike names, both password policies, fields), records
   (`signup_requests`, migration 0220), caps and expiry, approve/reject
   exactly once under `BEGIN IMMEDIATE`.
2. **Public endpoints** (`api/handlers_signup.go`): `GET /signup` (offered
   here? form token) and `POST /signup` (rate limits, honeypot, minimum fill
   time, generic name answers, Argon2id hash only, admin alert at most every
   15 minutes). Off by default; home and NetBird only unless allowed.
3. **Approval** (admin endpoints, jobs `signup.provision` and
   `signup.reject`): account (domain when this server runs a DC, else
   local), groups, home folder with quota (root op `files.home.ensure`),
   mailbox, Photos/Office access, two-factor at first sign-in
   (`mfa_required`), decision e-mail. Every step recorded; retry runs what's
   left.
4. **Password for domain accounts**: random first password; the request's
   hash becomes a claim the first sign-in uses to set the chosen password
   through `domain.user.password` (`SignIn.Claim`).
5. **UI**: "Request an account" on the sign-in screen; Control Panel ›
   Account requests (settings, waiting, decided, approve/reject dialogs,
   step badges, Run again).
6. **Tests**: unit tests with fakes, API tests on the fake DC, a real Samba
   DC in the Domain controller CI job.

## Choices

- **Hash plus claim, not a set-password link.** The person signs in with the
  password they chose; nothing needs delivering, nothing reversible is
  stored, and it works for domain accounts (which need the plain password
  once, given at that first sign-in).
- **The decision is taken in the handler, the work in a job.** The second
  of two approvals, or an approval after expiry, is a 409 straight away; the
  slow steps are a job with progress and a log.
- **The contact address is only for the decision e-mail.** It isn't checked
  and could be someone else's, so it never becomes the account's e-mail.
- **Local accounts** get no groups, home folder or mailbox (those are domain
  features here); the approval dialog says so and the API refuses them.

## Review of #64 (applied)

- Retries never adopt an account by time: only the local account carrying
  the request's own hash, or the domain account whose objectGUID was
  recorded when it was made.
- The two-factor requirement is written with the account (by user id or
  objectGUID), and approved accounts keep their last factor.
- The domain account stays off until the first second factor is confirmed;
  the claim is bound to the object and its pwdLastSet, set by name and
  checked again, and ends after an administrator's reset worked.
- Separate home and internet budgets; no rejection mail for internet
  requests unless asked; no display name in decision mails; privileged
  groups need a confirmation; busy requests can't be re-run; more reserved
  and look-alike names; home folders chowned through a no-follow
  descriptor; expiries and claim ends audited.

## Known limits

- A domain account's chosen password works from its first HardlineOS sign-in
  (desktop or sign-in provider); until its first second factor the account
  is off in the domain anyway.
- An approved person who first signs in from outside needs an administrator's
  setup code for two-factor set-up, as every account without two-factor does.
- Windows and SMB check passwords only, as for every domain account.
