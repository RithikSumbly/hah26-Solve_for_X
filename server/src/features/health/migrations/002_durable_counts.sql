-- Counts the health feature used to hold in memory, kept durable (a restart loses nothing):
-- the last event seq whose evaluation gaps are accounted for, and the per-interval request counters behind the "failed" state.
CREATE TABLE IF NOT EXISTS health_cursor (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  value INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS health_interval (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  key_ref TEXT NOT NULL,
  ok INTEGER NOT NULL DEFAULT 0,
  rej INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, key_ref)
);
CREATE TABLE IF NOT EXISTS health_streak (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  key_ref TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, key_ref)
);
