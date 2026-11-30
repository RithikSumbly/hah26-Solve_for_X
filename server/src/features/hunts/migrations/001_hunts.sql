CREATE TABLE IF NOT EXISTS hunts_saved (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  owner TEXT NOT NULL,
  shared INTEGER NOT NULL DEFAULT 0,
  query TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS hunts_saved_owner ON hunts_saved(tenant_id, owner, created_at);
CREATE TABLE IF NOT EXISTS hunts_hunt (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  every_s INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  notify INTEGER NOT NULL DEFAULT 0,
  last_seq INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_run_at TEXT,
  last_run_id TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS hunts_run (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  hunt_id TEXT NOT NULL,
  started TEXT NOT NULL,
  finished TEXT NOT NULL,
  from_seq INTEGER NOT NULL,
  through_seq INTEGER NOT NULL,
  scanned INTEGER NOT NULL,
  matched INTEGER NOT NULL,
  partial INTEGER NOT NULL DEFAULT 0,
  partial_reason TEXT,
  error TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS hunts_run_hunt ON hunts_run(tenant_id, hunt_id, started);
CREATE TABLE IF NOT EXISTS hunts_finding (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  hunt_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  event_ids TEXT NOT NULL,
  matched INTEGER NOT NULL,
  ts TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  response_id TEXT,
  triaged_by TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS hunts_finding_hunt ON hunts_finding(tenant_id, hunt_id, ts);
CREATE INDEX IF NOT EXISTS hunts_finding_status ON hunts_finding(tenant_id, status, ts);
CREATE TABLE IF NOT EXISTS hunts_searchlog (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  person TEXT NOT NULL,
  qhash TEXT NOT NULL,
  from_ts TEXT NOT NULL,
  to_ts TEXT NOT NULL,
  scanned INTEGER NOT NULL,
  matched INTEGER,
  ts TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS hunts_searchlog_ts ON hunts_searchlog(tenant_id, ts);
