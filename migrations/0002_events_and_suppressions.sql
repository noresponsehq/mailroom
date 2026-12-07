CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  callback_url TEXT NOT NULL,
  event_types_json TEXT NOT NULL,
  project_filter TEXT,
  secret_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_event_subs_active ON mcp_event_subscriptions(active, project_filter);

CREATE TABLE IF NOT EXISTS suppressed_recipients (
  email TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  event_id TEXT NOT NULL,
  suppressed_at INTEGER NOT NULL
);
