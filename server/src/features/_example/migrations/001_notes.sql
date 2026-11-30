CREATE TABLE IF NOT EXISTS example_notes (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS example_notes_created ON example_notes(tenant_id, created_at);
