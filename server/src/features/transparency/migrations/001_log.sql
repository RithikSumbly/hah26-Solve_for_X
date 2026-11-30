CREATE TABLE IF NOT EXISTS transparency_entries (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  idx INTEGER NOT NULL,
  kind TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  ledger_seq INTEGER NOT NULL,
  data TEXT NOT NULL,
  bundle TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, idx)
);
CREATE UNIQUE INDEX IF NOT EXISTS transparency_entries_ledger ON transparency_entries(tenant_id, ledger_seq);
CREATE INDEX IF NOT EXISTS transparency_entries_rule ON transparency_entries(tenant_id, rule_id, kind, idx);
CREATE TABLE IF NOT EXISTS transparency_state (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  cursor INTEGER NOT NULL,
  PRIMARY KEY (tenant_id)
);
CREATE TABLE IF NOT EXISTS transparency_checkpoints (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  size INTEGER NOT NULL,
  root TEXT NOT NULL,
  note TEXT NOT NULL,
  cosigned INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, size, root)
);
