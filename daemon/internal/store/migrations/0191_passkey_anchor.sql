-- Passkeys remember the directory object their account belonged to when
-- they were registered (decision 541): a passkey works only while the
-- account's recorded anchor is still that one. Existing passkeys get the
-- anchor recorded for their account now ('' for local accounts).
ALTER TABLE user_webauthn ADD COLUMN anchor TEXT NOT NULL DEFAULT '';
UPDATE user_webauthn SET anchor = COALESCE((SELECT s.guid FROM oidc_subjects s WHERE s.user_id = user_webauthn.user_id), '');
