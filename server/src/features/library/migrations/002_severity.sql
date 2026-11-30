-- A per-rule severity override, kept outside the rule text so the content hash and the certificate stay valid.
-- It belongs to one rule id: a new version of the rule (a new id) does not inherit it.
CREATE TABLE IF NOT EXISTS library_severity (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_id TEXT NOT NULL,
  level TEXT NOT NULL,
  reason TEXT NOT NULL,
  set_by TEXT NOT NULL,
  set_role TEXT NOT NULL,
  set_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, rule_id)
);
