-- Playbooks (guarded automation): the playbook, its runs, each run's steps and the approvals given. The ledger holds the history.
CREATE TABLE IF NOT EXISTS playbooks_playbook (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  steps TEXT NOT NULL,
  owner TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  version INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS playbooks_playbook_name ON playbooks_playbook(tenant_id, name);
CREATE TABLE IF NOT EXISTS playbooks_run (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  playbook_id TEXT NOT NULL,
  playbook_name TEXT NOT NULL,
  playbook_version INTEGER NOT NULL,
  playbook_sha256 TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  source_ref TEXT NOT NULL,
  host TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  error TEXT,
  rollback_status TEXT,
  rollback_by TEXT,
  rollback_reason TEXT,
  rollback_expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  finished_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS playbooks_run_created ON playbooks_run(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS playbooks_run_source ON playbooks_run(tenant_id, source_kind, source_ref);
CREATE TABLE IF NOT EXISTS playbooks_step (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  run_id TEXT NOT NULL,
  n INTEGER NOT NULL,
  type TEXT NOT NULL,
  spec TEXT NOT NULL,
  status TEXT NOT NULL,
  request TEXT,
  response TEXT,
  verification TEXT,
  rollback TEXT,
  expires_at TEXT,
  started TEXT,
  finished TEXT,
  PRIMARY KEY (tenant_id, run_id, n)
);
CREATE TABLE IF NOT EXISTS playbooks_approval (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  run_id TEXT NOT NULL,
  n INTEGER NOT NULL,
  scope TEXT NOT NULL,
  person TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT,
  at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, run_id, n, scope, person)
);
