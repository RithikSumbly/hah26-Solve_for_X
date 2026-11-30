-- Stored reports (immutable snapshots) and the daily coverage snapshot that makes a trend possible from the day it starts.
CREATE TABLE IF NOT EXISTS reports_report (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  period_from TEXT NOT NULL,
  period_to TEXT NOT NULL,
  generated_by TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  ledger_seq INTEGER NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS reports_report_time ON reports_report(tenant_id, generated_at);
-- One row per day, technique and ring: how many live bred rules carry that ATT&CK tag in that ring.
CREATE TABLE IF NOT EXISTS reports_snapshot (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  day TEXT NOT NULL,
  technique TEXT NOT NULL,
  ring TEXT NOT NULL,
  rules INTEGER NOT NULL,
  taken_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, day, technique, ring)
);
-- One row per day, written once the day's rows are complete (so a half-written day is never read as a snapshot).
CREATE TABLE IF NOT EXISTS reports_snapshot_day (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  day TEXT NOT NULL,
  taken_at TEXT NOT NULL,
  live_rules INTEGER NOT NULL,
  unmapped_rules INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, day)
);
