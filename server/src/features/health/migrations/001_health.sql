CREATE TABLE IF NOT EXISTS health_state (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  scope TEXT NOT NULL,
  subject TEXT NOT NULL,
  state TEXT NOT NULL,
  since TEXT NOT NULL,
  PRIMARY KEY (tenant_id, scope, subject)
);
CREATE TABLE IF NOT EXISTS health_reject (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  key_ref TEXT NOT NULL,
  minute TEXT NOT NULL,
  reason TEXT NOT NULL,
  parse INTEGER NOT NULL DEFAULT 0,
  n INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, key_ref, minute, reason)
);
CREATE INDEX IF NOT EXISTS health_reject_minute ON health_reject(tenant_id, minute);
CREATE TABLE IF NOT EXISTS health_rule_bucket (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_id TEXT NOT NULL,
  hour TEXT NOT NULL,
  evals INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  timeouts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, rule_id, hour)
);
CREATE TABLE IF NOT EXISTS health_gap (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  from_seq INTEGER NOT NULL,
  to_seq INTEGER NOT NULL,
  events INTEGER NOT NULL,
  reason TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  closed INTEGER NOT NULL DEFAULT 0,
  rerun_hits INTEGER,
  rerun_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS health_gap_rule ON health_gap(tenant_id, rule_id, closed);
CREATE TABLE IF NOT EXISTS health_alert (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  closed_at TEXT,
  acked_by TEXT,
  acked_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS health_alert_open ON health_alert(tenant_id, status, kind, subject);
CREATE TABLE IF NOT EXISTS health_threshold (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  key TEXT NOT NULL,
  value INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, key)
);
