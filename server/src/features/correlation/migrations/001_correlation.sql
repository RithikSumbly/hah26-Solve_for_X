-- F12 correlation detections. A rule, its persisted window state, its firings, its history tests, its approvals and lifecycle.
CREATE TABLE IF NOT EXISTS correlation_rule (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT,
  title TEXT NOT NULL,
  yaml TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  paused INTEGER NOT NULL DEFAULT 0,
  base_ids TEXT NOT NULL DEFAULT '[]',
  live_cursor INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  shadow_at TEXT,
  shadow_by TEXT,
  active_at TEXT,
  active_by TEXT,
  retired_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS correlation_rule_status ON correlation_rule(tenant_id, status);
CREATE TABLE IF NOT EXISTS correlation_state (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_id TEXT NOT NULL,
  group_key TEXT NOT NULL,
  json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, rule_id, group_key)
);
CREATE TABLE IF NOT EXISTS correlation_hit (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  mode TEXT NOT NULL,
  group_key TEXT NOT NULL,
  ts TEXT NOT NULL,
  window_start TEXT NOT NULL,
  count INTEGER NOT NULL,
  event_ids TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS correlation_hit_rule ON correlation_hit(tenant_id, rule_id, ts);
CREATE INDEX IF NOT EXISTS correlation_hit_mode ON correlation_hit(tenant_id, mode, ts);
CREATE TABLE IF NOT EXISTS correlation_test (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  report TEXT,
  error TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS correlation_test_rule ON correlation_test(tenant_id, rule_id, requested_at);
CREATE TABLE IF NOT EXISTS correlation_approval (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  approver TEXT NOT NULL,
  reason TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  used_by TEXT,
  used_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS correlation_approval_rule ON correlation_approval(tenant_id, rule_id, status);
CREATE TABLE IF NOT EXISTS correlation_history (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT,
  actor TEXT NOT NULL,
  reason TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS correlation_history_rule ON correlation_history(tenant_id, rule_id, ts);
CREATE TABLE IF NOT EXISTS correlation_stepup (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  session_id TEXT NOT NULL,
  stepup_at TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  action TEXT NOT NULL,
  PRIMARY KEY (tenant_id, session_id, stepup_at)
);
