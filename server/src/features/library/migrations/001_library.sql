-- Detection library management. Core rules are immutable and content-addressed; a change is a new version proposed here,
-- gated by the engine, and only a version the gate releases is handed to the core (facade.importCertifiedRule) in shadow.
CREATE TABLE IF NOT EXISTS library_version (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  root_id TEXT NOT NULL,
  parent_rule_id TEXT,
  version_no INTEGER NOT NULL,
  source TEXT NOT NULL,
  yaml TEXT NOT NULL,
  yaml_sha256 TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  dry_run INTEGER NOT NULL DEFAULT 0,
  rule_id TEXT,
  verdict TEXT,
  reasons TEXT NOT NULL DEFAULT '[]',
  checks TEXT NOT NULL DEFAULT '[]',
  metrics TEXT,
  certificate TEXT,
  proposed_by TEXT NOT NULL,
  batch_id TEXT,
  pack_name TEXT,
  exception_id TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS library_version_root ON library_version(tenant_id, root_id, version_no);
CREATE INDEX IF NOT EXISTS library_version_rule ON library_version(tenant_id, rule_id);
CREATE INDEX IF NOT EXISTS library_version_batch ON library_version(tenant_id, batch_id);
CREATE TABLE IF NOT EXISTS library_meta (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  root_id TEXT NOT NULL,
  owner TEXT,
  tags TEXT NOT NULL DEFAULT '[]',
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, root_id)
);
CREATE TABLE IF NOT EXISTS library_review (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  root_id TEXT NOT NULL,
  target TEXT NOT NULL,
  reviewer TEXT NOT NULL,
  verdict TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS library_review_root ON library_review(tenant_id, root_id, at);
CREATE TABLE IF NOT EXISTS library_exception (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  root_id TEXT NOT NULL,
  parent_rule_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  reason TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  version_id TEXT,
  rule_id TEXT,
  hidden_at_preview INTEGER NOT NULL,
  preview_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS library_exception_root ON library_exception(tenant_id, root_id, status);
CREATE TABLE IF NOT EXISTS library_preview (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  scope_sha256 TEXT NOT NULL,
  yaml_sha256 TEXT NOT NULL,
  hits_before INTEGER NOT NULL,
  hits_after INTEGER NOT NULL,
  hidden INTEGER NOT NULL,
  through_seq INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS library_pack (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS library_pack_name ON library_pack(tenant_id, name, version);
CREATE TABLE IF NOT EXISTS library_pack_rule (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  pack_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, pack_id, rule_id)
);
CREATE TABLE IF NOT EXISTS library_git (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  repo_sha256 TEXT NOT NULL,
  branch TEXT NOT NULL,
  commit_sha TEXT,
  files INTEGER NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  pack_id TEXT,
  unchanged INTEGER NOT NULL DEFAULT 0,
  by_actor TEXT NOT NULL,
  at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
