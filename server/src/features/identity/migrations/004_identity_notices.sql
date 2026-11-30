-- Security pass 7, F9 residual: a notice kept for a person until their next sign-in shows it once (a recovery was issued for them).
CREATE TABLE IF NOT EXISTS identity_notices (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  person TEXT NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  seen_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS identity_notices_person ON identity_notices(tenant_id, person, seen_at);
