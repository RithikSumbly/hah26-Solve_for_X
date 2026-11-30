CREATE TABLE IF NOT EXISTS algebra_cache (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_sha256 TEXT NOT NULL,
  ruleset_key TEXT NOT NULL,
  json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, rule_sha256, ruleset_key)
);
