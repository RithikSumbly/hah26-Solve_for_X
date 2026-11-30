-- The alert queue. Rule hits (read from the core's rule_hits by our own cursor) become alerts, deduplicated by rule, host and window.
CREATE TABLE IF NOT EXISTS alerts_alert (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  ring TEXT NOT NULL,
  source TEXT NOT NULL,
  status TEXT NOT NULL,
  verdict TEXT,
  assignee TEXT,
  severity TEXT NOT NULL,
  priority INTEGER NOT NULL,
  confidence REAL NOT NULL,
  criticality INTEGER NOT NULL,
  hit_count INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  first_touch_at TEXT,
  first_touch_due TEXT NOT NULL,
  resolve_due TEXT NOT NULL,
  resolved_at TEXT,
  sla_breached_at TEXT,
  response_id TEXT,
  recurrence_of TEXT,
  suppression_id TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS alerts_alert_open ON alerts_alert(tenant_id, status, priority);
CREATE INDEX IF NOT EXISTS alerts_alert_dedup ON alerts_alert(tenant_id, rule_id, host, kind, last_seen);
CREATE TABLE IF NOT EXISTS alerts_hit (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  alert_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  PRIMARY KEY (tenant_id, alert_id, event_id)
);
CREATE TABLE IF NOT EXISTS alerts_note (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  alert_id TEXT NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS alerts_note_alert ON alerts_note(tenant_id, alert_id, created_at);
CREATE TABLE IF NOT EXISTS alerts_history (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  alert_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  field TEXT NOT NULL,
  from_value TEXT,
  to_value TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS alerts_history_alert ON alerts_history(tenant_id, alert_id, ts);
CREATE TABLE IF NOT EXISTS alerts_suppression (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  reason TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  deleted_at TEXT,
  expired_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS alerts_preview (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  spec_sha256 TEXT NOT NULL,
  result TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS alerts_sla (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  severity TEXT NOT NULL,
  first_touch_min INTEGER NOT NULL,
  resolve_min INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, severity)
);
CREATE TABLE IF NOT EXISTS alerts_asset (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  glob TEXT NOT NULL,
  level INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, glob)
);
-- One row per verdict given on an alert, so a rule's false-positive record can be reported later.
CREATE TABLE IF NOT EXISTS alerts_feedback (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  alert_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  actor TEXT NOT NULL,
  ts TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS alerts_feedback_rule ON alerts_feedback(tenant_id, rule_id);
-- Our own cursors and the hunt and correlation events already handled (idempotency by bus event id).
CREATE TABLE IF NOT EXISTS alerts_state (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  k TEXT NOT NULL,
  v TEXT NOT NULL,
  PRIMARY KEY (tenant_id, k)
);
