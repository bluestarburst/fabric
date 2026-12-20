PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS fabric_meta (
  key TEXT PRIMARY KEY NOT NULL,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO fabric_meta(key, value) VALUES ('catalog_revision', '0');
INSERT OR IGNORE INTO fabric_meta(key, value) VALUES ('schema_version', '1');

CREATE TABLE IF NOT EXISTS provider_leases (
  provider_id TEXT NOT NULL,
  runtime_instance_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  health TEXT NOT NULL,
  lease_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  PRIMARY KEY(provider_id, runtime_instance_id)
);
CREATE INDEX IF NOT EXISTS provider_leases_expiry_idx ON provider_leases(expires_at);

CREATE TABLE IF NOT EXISTS provider_keys (
  provider_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  public_key_base64 TEXT NOT NULL,
  trusted_at TEXT NOT NULL,
  PRIMARY KEY(provider_id, key_id)
);

CREATE TABLE IF NOT EXISTS catalog_tools (
  provider_id TEXT NOT NULL,
  runtime_instance_id TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  descriptor_digest TEXT NOT NULL,
  descriptor_json TEXT NOT NULL,
  PRIMARY KEY(provider_id, runtime_instance_id, tool_id),
  FOREIGN KEY(provider_id, runtime_instance_id)
    REFERENCES provider_leases(provider_id, runtime_instance_id)
    ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS catalog_tools_id_idx ON catalog_tools(tool_id);

CREATE TABLE IF NOT EXISTS proposals (
  proposal_id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  artifact_digest TEXT NOT NULL,
  proposal_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_records (
  audit_id TEXT PRIMARY KEY NOT NULL,
  occurred_at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  subject TEXT NOT NULL,
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL,
  previous_digest TEXT,
  record_digest TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_results (
  caller_identity TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  result_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY(caller_identity, idempotency_key)
);

CREATE TABLE IF NOT EXISTS used_approval_proofs (
  proof_id TEXT PRIMARY KEY NOT NULL,
  used_at TEXT NOT NULL,
  subject_digest TEXT NOT NULL,
  action TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_approvals (
  subject_digest TEXT PRIMARY KEY NOT NULL,
  action TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  caller_identity TEXT NOT NULL,
  request_json TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL,
  approval_proof TEXT
);
CREATE INDEX IF NOT EXISTS pending_approvals_status_expiry_idx
  ON pending_approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS durable_requests (
  request_id TEXT PRIMARY KEY NOT NULL,
  idempotency_key TEXT NOT NULL,
  state TEXT NOT NULL,
  request_json TEXT NOT NULL,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id TEXT UNIQUE NOT NULL,
  topic TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  acknowledged_at TEXT
);
