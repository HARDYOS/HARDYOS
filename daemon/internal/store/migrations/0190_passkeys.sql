-- Passkeys and security keys (WebAuthn), decisions 540-549,
-- docs/plans/passkeys.md.

-- An account's passkeys. Only public material is kept: the credential id
-- and its COSE public key (the private key never leaves the
-- authenticator). sign_count is the last counter seen (a counter that
-- goes back marks clone_warning_at and the passkey stops working);
-- flags are the user-verified/backup bits seen at registration;
-- rp_id is the relying party (the base domain) it was made for: a
-- passkey works only where the browser is on a name under it.
-- passwordless: the owner allowed it to sign in without the password
-- (only with user verification at that sign-in).
CREATE TABLE user_webauthn (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id            INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id      BLOB NOT NULL UNIQUE,
    public_key         BLOB NOT NULL,
    sign_count         INTEGER NOT NULL DEFAULT 0,
    aaguid             BLOB,
    transports         TEXT NOT NULL DEFAULT '[]',
    attestation_format TEXT NOT NULL DEFAULT '',
    flags              INTEGER NOT NULL DEFAULT 0,
    rp_id              TEXT NOT NULL,
    name               TEXT NOT NULL,
    passwordless       INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL,
    last_used_at       TEXT,
    last_used_ip       TEXT NOT NULL DEFAULT '',
    clone_warning_at   TEXT
);
CREATE INDEX user_webauthn_user ON user_webauthn(user_id);

-- The random user handle (WebAuthn user.id) of each account on this
-- server: 32 random bytes, never the user id or name, so an
-- authenticator's list says nothing about accounts and two servers'
-- passkeys for the same person never overwrite each other.
CREATE TABLE user_webauthn_handles (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    handle  BLOB NOT NULL UNIQUE
);
