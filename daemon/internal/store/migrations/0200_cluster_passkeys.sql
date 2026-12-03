-- Passkeys shared across the cluster (decisions 550-559,
-- docs/plans/cluster-passkeys.md).

-- synced: this row is this server's copy of a passkey kept in the
-- cluster's replicated state (a domain account's, mapped to this row by
-- its directory anchor). Only the cluster sync writes such rows; changes
-- to them are cluster-state changes. 0: this server's own passkey.
-- handle: the WebAuthn user handle this passkey was made with when it
-- isn't this server's handle for the account (a passkey made on another
-- member, or kept after leaving the cluster). NULL: the account's handle
-- in user_webauthn_handles.
ALTER TABLE user_webauthn ADD COLUMN synced INTEGER NOT NULL DEFAULT 0;
ALTER TABLE user_webauthn ADD COLUMN handle BLOB;

-- Shared passkeys of a directory object this server removed while it
-- couldn't tell the cluster (hardyctl reset-2fa): they don't work here,
-- and hardyd removes them from the cluster as soon as it can.
CREATE TABLE passkey_sync_pending (
    anchor     TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);

-- dormant: a copy this server can't confirm with the cluster now (it
-- doesn't take part, can't map the anchor, or the passkey left the state
-- without a record of its removal). It never signs in, but it still
-- counts as the account's second factor, like a passkey made for an old
-- base (decisions 542, 560): losing track of the cluster never turns
-- two-factor sign-in off.
ALTER TABLE user_webauthn ADD COLUMN dormant INTEGER NOT NULL DEFAULT 0;
-- detached_at: a copy that became this server's own when it left the
-- cluster. Never shared again on its own (decision 560).
ALTER TABLE user_webauthn ADD COLUMN detached_at TEXT;

-- Dormant copies removed here while the cluster couldn't be told: never
-- copied here again, and removed from the cluster as soon as it can be.
-- keep_one: the removal must leave the account a usable shared passkey
-- (an administrator without another factor here, decision 556); done:
-- the cluster refused it for that reason, so it stays removed here only.
CREATE TABLE passkey_sync_removed (
    credential_id BLOB PRIMARY KEY,
    anchor        TEXT NOT NULL,
    keep_one      INTEGER NOT NULL DEFAULT 0,
    done          INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
