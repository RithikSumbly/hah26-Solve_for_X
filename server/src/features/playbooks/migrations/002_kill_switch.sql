-- The kill switch: one row per tenant. While active is 1, no contain or release step runs. The ledger holds each change.
CREATE TABLE IF NOT EXISTS playbooks_switch (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  active INTEGER NOT NULL,
  reason TEXT NOT NULL,
  changed_by TEXT NOT NULL,
  changed_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id)
);
