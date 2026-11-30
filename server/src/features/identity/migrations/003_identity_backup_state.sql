-- Security pass 7, F20 residual: the last backed-up (BS) bit seen for a passkey, so a change is noticed. BS may change legitimately.
ALTER TABLE identity_credentials ADD COLUMN backup_state INTEGER;
