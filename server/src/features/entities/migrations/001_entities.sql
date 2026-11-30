-- Derived entities: hosts (event Computer) and users (event User). Counters are rebuilt from `events` after a cursor of our own.
CREATE TABLE IF NOT EXISTS entities_entity (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  name TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  events_total INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, kind, name_lc)
);
CREATE INDEX IF NOT EXISTS entities_entity_seen ON entities_entity(tenant_id, kind, last_seen);
CREATE TABLE IF NOT EXISTS entities_daily (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  day TEXT NOT NULL,
  events INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, kind, name_lc, day)
);
CREATE TABLE IF NOT EXISTS entities_proc (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  image_lc TEXT NOT NULL,
  image TEXT NOT NULL,
  events INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (tenant_id, kind, name_lc, image_lc)
);
CREATE INDEX IF NOT EXISTS entities_proc_image ON entities_proc(tenant_id, kind, image_lc);
CREATE TABLE IF NOT EXISTS entities_ev (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  seq INTEGER NOT NULL,
  id TEXT NOT NULL,
  ts TEXT NOT NULL,
  PRIMARY KEY (tenant_id, kind, name_lc, seq)
);
CREATE INDEX IF NOT EXISTS entities_ev_ts ON entities_ev(tenant_id, kind, name_lc, ts);
CREATE INDEX IF NOT EXISTS entities_ev_id ON entities_ev(tenant_id, id);
CREATE TABLE IF NOT EXISTS entities_cursor (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
