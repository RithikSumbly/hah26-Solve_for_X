-- Severity is now the rule's own level and urgency is severity moved by the asset (the earlier model mixed them with evidence).
-- The table already carries tenant_id (see 001), so the new columns need none.
-- The columns are nullable: rows made by the earlier model are filled in at start-up (urgency = the severity they were given), not rewritten.
ALTER TABLE alerts_alert ADD COLUMN urgency TEXT;
ALTER TABLE alerts_alert ADD COLUMN severity_basis TEXT;
ALTER TABLE alerts_alert ADD COLUMN urgency_basis TEXT;
CREATE INDEX IF NOT EXISTS alerts_alert_urgency ON alerts_alert(tenant_id, urgency, status);
