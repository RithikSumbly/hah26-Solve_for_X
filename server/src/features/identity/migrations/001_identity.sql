-- People who sign in (machines keep API keys). A person's role comes from here, not from a key.
CREATE TABLE IF NOT EXISTS identity_people (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  person TEXT NOT NULL,
  display TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'invited',
  automation INTEGER NOT NULL DEFAULT 0,
  demo INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  disabled_at TEXT,
  PRIMARY KEY (tenant_id, person)
);
-- Passkeys (WebAuthn public keys; no secret is ever stored).
CREATE TABLE IF NOT EXISTS identity_credentials (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  person TEXT NOT NULL,
  cred_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS identity_credentials_cred ON identity_credentials(tenant_id, cred_id);
CREATE INDEX IF NOT EXISTS identity_credentials_person ON identity_credentials(tenant_id, person);
-- The password fallback: automation accounts only (scrypt).
CREATE TABLE IF NOT EXISTS identity_passwords (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  person TEXT NOT NULL,
  scrypt TEXT NOT NULL,
  fail_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, person)
);
-- Sessions: the token is stored hashed; the cookie holds the token.
CREATE TABLE IF NOT EXISTS identity_sessions (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  person TEXT NOT NULL,
  method TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  idle_expires_at TEXT NOT NULL,
  abs_expires_at TEXT NOT NULL,
  stepup_at TEXT,
  ip TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  revoked_at TEXT,
  revoked_by TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS identity_sessions_token ON identity_sessions(token_hash);
CREATE INDEX IF NOT EXISTS identity_sessions_person ON identity_sessions(tenant_id, person);
-- Invite and recovery tickets: single use, hashed, 24 h.
CREATE TABLE IF NOT EXISTS identity_tickets (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  hash TEXT NOT NULL,
  person TEXT NOT NULL,
  kind TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  PRIMARY KEY (tenant_id, hash)
);
-- Every sign-in attempt, for the admin's view (the ledger carries the successes, and failures in aggregate).
CREATE TABLE IF NOT EXISTS identity_signins (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  ts TEXT NOT NULL,
  person TEXT,
  method TEXT NOT NULL,
  outcome TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS identity_signins_ts ON identity_signins(tenant_id, ts);
-- One WebAuthn ceremony in flight (login, registration, step-up): single use, five minutes.
CREATE TABLE IF NOT EXISTS identity_challenges (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  person TEXT,
  challenge TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  PRIMARY KEY (tenant_id, id)
);
-- Step-up: one fresh assertion, bound to a session, a target (the rule) and the rule's sha256, for the actions listed.
CREATE TABLE IF NOT EXISTS identity_stepups (
  tenant_id TEXT NOT NULL DEFAULT 'default',
  nonce TEXT NOT NULL,
  session_id TEXT NOT NULL,
  person TEXT NOT NULL,
  actions TEXT NOT NULL,
  remaining TEXT NOT NULL,
  target TEXT NOT NULL,
  bind_sha256 TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL,
  created_at TEXT NOT NULL,
  verified_at TEXT,
  expires_at TEXT,
  token_hash TEXT,
  used_at TEXT,
  PRIMARY KEY (tenant_id, nonce)
);
CREATE UNIQUE INDEX IF NOT EXISTS identity_stepups_token ON identity_stepups(token_hash);
