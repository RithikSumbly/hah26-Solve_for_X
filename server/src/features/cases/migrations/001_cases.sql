-- Cases: an owner, a status, tasks, comments and links to alerts, entities, rules and responses. The ledger holds the history.
CREATE TABLE IF NOT EXISTS cases_case (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  number INTEGER NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL,
  priority TEXT NOT NULL,
  owner TEXT,
  created_by TEXT NOT NULL,
  outcome TEXT,
  lessons TEXT,
  rule_to_improve TEXT,
  waived_tasks TEXT,
  due_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  handoff_to TEXT,
  handoff_from TEXT,
  handoff_note TEXT,
  handoff_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS cases_case_number ON cases_case(tenant_id, number);
CREATE INDEX IF NOT EXISTS cases_case_status ON cases_case(tenant_id, status, updated_at);
CREATE TABLE IF NOT EXISTS cases_link (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ref TEXT NOT NULL,
  added_by TEXT NOT NULL,
  added_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS cases_link_unique ON cases_link(tenant_id, case_id, kind, ref);
CREATE INDEX IF NOT EXISTS cases_link_ref ON cases_link(tenant_id, kind, ref);
CREATE TABLE IF NOT EXISTS cases_task (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  title TEXT NOT NULL,
  assignee TEXT,
  due_at TEXT,
  status TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  done_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS cases_task_case ON cases_task(tenant_id, case_id, created_at);
CREATE TABLE IF NOT EXISTS cases_comment (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  supersedes TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS cases_comment_case ON cases_comment(tenant_id, case_id, created_at);
