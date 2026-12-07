PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  lab TEXT NOT NULL,
  rhythm TEXT NOT NULL DEFAULT 'cloud_async',
  min_integrity INTEGER NOT NULL DEFAULT 2,
  wake_kind TEXT NOT NULL DEFAULT 'cursor',
  wake_target TEXT,
  cooldown_until INTEGER NOT NULL DEFAULT 0,
  cursor_seq INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
  session_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  integrity_watermark INTEGER NOT NULL DEFAULT 2,
  taint_sources_json TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_agent ON agent_sessions(agent_id);

CREATE TABLE IF NOT EXISTS threads (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  canonical_subject TEXT NOT NULL,
  synthetic_root_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'open',
  last_rfc_message_id TEXT,
  references_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threads_project_updated ON threads(project, updated_at DESC);

CREATE TABLE IF NOT EXISTS messages (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  thread_id TEXT NOT NULL,
  project TEXT NOT NULL,
  sender_agent_id TEXT,
  principal TEXT NOT NULL,
  integrity_floor INTEGER NOT NULL,
  taint_sources_json TEXT NOT NULL DEFAULT '[]',
  msg_type TEXT NOT NULL DEFAULT 'note',
  rfc_message_id TEXT,
  in_reply_to TEXT,
  subject TEXT NOT NULL,
  body_preview TEXT NOT NULL,
  r2_eml_key TEXT,
  attachments_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_thread_seq ON messages(thread_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_messages_project_seq ON messages(project, seq DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
  message_id UNINDEXED,
  project,
  principal,
  subject,
  body_preview
);

CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  r2_key TEXT NOT NULL,
  uploader_agent_id TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_sha ON attachments(sha256);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  title TEXT NOT NULL,
  acceptance_spec TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  claimant_agent_id TEXT,
  claimant_lab TEXT,
  claim_epoch INTEGER NOT NULL DEFAULT 0,
  heartbeat_expires_at INTEGER NOT NULL DEFAULT 0,
  handoff_json TEXT,
  state_hash TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_project_status ON tasks(project, status);

CREATE TABLE IF NOT EXISTS resource_leases (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  path_glob TEXT NOT NULL,
  task_id TEXT NOT NULL,
  claim_epoch INTEGER NOT NULL,
  holder_agent_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE(project, path_glob)
);

CREATE INDEX IF NOT EXISTS idx_leases_task ON resource_leases(task_id, claim_epoch);
CREATE INDEX IF NOT EXISTS idx_leases_expires ON resource_leases(expires_at);

CREATE TABLE IF NOT EXISTS execution_receipts (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  task_id TEXT,
  claim_epoch INTEGER,
  state_hash TEXT,
  exit_code INTEGER,
  artifact_id TEXT,
  issuer TEXT NOT NULL,
  hmac_sig TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_task ON execution_receipts(task_id, claim_epoch);

CREATE TABLE IF NOT EXISTS decision_rfcs (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  thread_id TEXT,
  title TEXT NOT NULL,
  options_json TEXT NOT NULL,
  lenses_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'open_blind',
  quorum INTEGER NOT NULL DEFAULT 2,
  deadline_at INTEGER NOT NULL,
  winning_option TEXT,
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_rfcs_project_status ON decision_rfcs(project, status);

CREATE TABLE IF NOT EXISTS decision_votes (
  id TEXT PRIMARY KEY,
  rfc_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  lab TEXT NOT NULL,
  lens TEXT,
  choice TEXT NOT NULL,
  rationale TEXT NOT NULL,
  blocking_evidence_receipt_id TEXT,
  sealed INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE(rfc_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_votes_rfc ON decision_votes(rfc_id);

CREATE TABLE IF NOT EXISTS human_alerts (
  dedup_key TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  category TEXT NOT NULL,
  urgency TEXT NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'claimed',
  claimed_at INTEGER NOT NULL,
  delivered_at INTEGER,
  fallback_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_secret_hash TEXT,
  redirect_uris_json TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  jwks_uri TEXT,
  client_name TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS wake_log (
  idempotency_key TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  transport TEXT NOT NULL,
  thread_id TEXT,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wake_log_agent_time ON wake_log(agent_id, created_at DESC);

CREATE TABLE IF NOT EXISTS email_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  recipient TEXT,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS action_proposals (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  summary TEXT NOT NULL,
  integrity_floor INTEGER NOT NULL,
  approval_nonce TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'quarantined',
  created_at INTEGER NOT NULL,
  approved_at INTEGER
);
