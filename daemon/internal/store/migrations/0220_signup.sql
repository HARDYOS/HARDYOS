-- Family sign-up with administrator approval (decisions 590-594).
--
-- signup_requests holds what someone asked for on the sign-in page. No
-- account exists until an administrator approves; the password is only an
-- Argon2id hash (the same scheme as local accounts), cleared as soon as it
-- has been handed on (to the local account, or to signup_claims for a
-- domain account) or the request is rejected or expires. addr_key is
-- auth.AddrKey of the sender (IPv6 per /64) for the per-address cap;
-- addr_coarse is what administrators see (IPv4 /24, IPv6 /48).
CREATE TABLE signup_requests (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL,
    skeleton       TEXT NOT NULL,
    display_name   TEXT NOT NULL,
    email          TEXT NOT NULL DEFAULT '',
    note           TEXT NOT NULL DEFAULT '',
    password_hash  TEXT NOT NULL DEFAULT '',
    addr_key       TEXT NOT NULL,
    addr_coarse    TEXT NOT NULL DEFAULT '',
    origin         TEXT NOT NULL,           -- home | public
    state          TEXT NOT NULL,           -- pending | approved | rejected | expired
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    decided_at     TEXT,
    decided_by     TEXT NOT NULL DEFAULT '',
    reject_reason  TEXT NOT NULL DEFAULT '',
    -- What the approving administrator chose.
    final_username TEXT NOT NULL DEFAULT '',
    account_source TEXT NOT NULL DEFAULT '', -- local | domain
    principal      TEXT NOT NULL DEFAULT '', -- alice or HOME\alice
    groups         TEXT NOT NULL DEFAULT '[]',
    quota_bytes    INTEGER,
    -- Provisioning: one JSON entry per step, the account's identity once
    -- made (local user id, or the domain account's objectGUID), whether
    -- every step is done, the latest job and whether the e-mail went.
    steps          TEXT NOT NULL DEFAULT '[]',
    account_ref    TEXT NOT NULL DEFAULT '',
    provisioned    INTEGER NOT NULL DEFAULT 0,
    job_id         TEXT NOT NULL DEFAULT '',
    mailed         INTEGER NOT NULL DEFAULT 0,
    updated_at     TEXT NOT NULL
);
-- One pending request per name and look-alike, also under a race.
CREATE UNIQUE INDEX signup_requests_pending_skeleton ON signup_requests (skeleton) WHERE state = 'pending';
CREATE INDEX signup_requests_state ON signup_requests (state, created_at);
CREATE INDEX signup_requests_addr ON signup_requests (addr_key, state);

-- A domain account made from a request is made turned off, with a random
-- password nobody knows. The hash of the person's own password waits here:
-- a sign-in whose password matches it, for that very directory object
-- (guid) and while the domain password is still the one HardlineOS last
-- set (pwd_last_set), is let in to set up two-factor sign-in; the first
-- sign-in sets the password in the domain (password_set), and the first
-- confirmed second factor turns the account on and ends the claim
-- (decisions 591, 593).
CREATE TABLE signup_claims (
    account       TEXT PRIMARY KEY,         -- sAMAccountName, lower case
    guid          TEXT NOT NULL,            -- the account's objectGUID
    request_id    INTEGER NOT NULL,
    password_hash TEXT NOT NULL,
    pwd_last_set  INTEGER NOT NULL DEFAULT 0, -- unix seconds, as the directory said last
    password_set  INTEGER NOT NULL DEFAULT 0,
    expires_at    TEXT NOT NULL
);

-- Accounts that must set up two-factor sign-in before anything else (as
-- an administrator past the grace period) and keep a second factor: a
-- local account by its id, a domain account by its directory anchor
-- (objectGUID, as oidc_subjects.guid records it).
CREATE TABLE mfa_required (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    anchor     TEXT NOT NULL DEFAULT '',
    reason     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    CHECK ((user_id IS NOT NULL) != (anchor != ''))
);
CREATE UNIQUE INDEX mfa_required_user ON mfa_required (user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX mfa_required_anchor ON mfa_required (anchor) WHERE anchor != '';
