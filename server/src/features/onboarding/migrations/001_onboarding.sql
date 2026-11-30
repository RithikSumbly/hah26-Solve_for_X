CREATE TABLE IF NOT EXISTS onboarding_source (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  baseline_state TEXT NOT NULL DEFAULT 'none',
  baseline_marked_by TEXT,
  baseline_marked_at TEXT,
  baseline_confirmed_by TEXT,
  baseline_confirmed_at TEXT,
  baseline_note TEXT,
  baseline_snapshot TEXT,
  PRIMARY KEY (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS onboarding_import (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  source TEXT NOT NULL,
  filename TEXT NOT NULL,
  kind TEXT NOT NULL,
  declared_size INTEGER NOT NULL,
  received_bytes INTEGER NOT NULL DEFAULT 0,
  next_chunk INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT,
  status TEXT NOT NULL,
  counts TEXT,
  mapping TEXT,
  unmapped TEXT,
  created_by TEXT NOT NULL,
  credential TEXT NOT NULL,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  error TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS onboarding_import_i_source ON onboarding_import (tenant_id, source);
CREATE TABLE IF NOT EXISTS onboarding_reject (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  import_id TEXT NOT NULL,
  line INTEGER NOT NULL,
  reason TEXT NOT NULL,
  excerpt TEXT NOT NULL,
  PRIMARY KEY (tenant_id, import_id, line)
);
CREATE TABLE IF NOT EXISTS onboarding_event (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  import_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  source TEXT NOT NULL,
  id TEXT NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY (tenant_id, import_id, seq)
);
CREATE INDEX IF NOT EXISTS onboarding_event_i_source ON onboarding_event (tenant_id, source);
CREATE TABLE IF NOT EXISTS onboarding_intel (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  source TEXT NOT NULL,
  format TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  input_id TEXT NOT NULL,
  title TEXT NOT NULL,
  text TEXT NOT NULL,
  url TEXT NOT NULL,
  observables INTEGER NOT NULL,
  skipped TEXT NOT NULL,
  techniques TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
