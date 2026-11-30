-- Security pass 9, L3: which passkey opened a session, so a one-time recovery notice can be kept from the session that redeemed the recovery.
ALTER TABLE identity_sessions ADD COLUMN credential_id TEXT;
