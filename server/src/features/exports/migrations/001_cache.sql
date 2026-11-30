CREATE TABLE IF NOT EXISTS exports_cache (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_sha256 TEXT NOT NULL,
  json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, rule_sha256)
);
CREATE TABLE IF NOT EXISTS exports_parity (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  rule_sha256 TEXT NOT NULL,
  through_seq INTEGER NOT NULL,
  json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, rule_sha256, through_seq)
);
