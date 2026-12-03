-- Passkeys across the cluster, security review of #55 (decisions
-- 560-562). 0200 shipped in #55; these columns and the table follow it.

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
-- passkey_created: when the passkey was made (the cluster's record of an
-- anchor purge counts as evidence only against passkeys made before it).
CREATE TABLE passkey_sync_removed (
    credential_id   BLOB PRIMARY KEY,
    anchor          TEXT NOT NULL,
    passkey_created TEXT NOT NULL DEFAULT '',
    keep_one      INTEGER NOT NULL DEFAULT 0,
    done          INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
