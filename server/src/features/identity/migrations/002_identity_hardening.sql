-- Security pass 7: a recovery for an approver or admin is two people (request, then a second person's confirmation); the sign-in
-- lockout counts failures per account and address; a passkey's backup eligibility is remembered so a flip is noticed.
CREATE TABLE IF NOT EXISTS identity_recoveries (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  person TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  confirmed_by TEXT,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS identity_recoveries_person ON identity_recoveries(tenant_id, person, status);
CREATE INDEX IF NOT EXISTS identity_signins_fail ON identity_signins(tenant_id, person, ip, ts);
ALTER TABLE identity_credentials ADD COLUMN backup_eligible INTEGER;
