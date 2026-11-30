CREATE TABLE IF NOT EXISTS onboarding_chunk (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  import_id TEXT NOT NULL,
  n INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  received_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, import_id, n)
);
ALTER TABLE onboarding_intel ADD COLUMN run_state TEXT;
ALTER TABLE onboarding_intel ADD COLUMN run_error TEXT;
ALTER TABLE onboarding_intel ADD COLUMN run_result TEXT;
ALTER TABLE onboarding_intel ADD COLUMN run_started_at TEXT;
ALTER TABLE onboarding_intel ADD COLUMN run_finished_at TEXT;
