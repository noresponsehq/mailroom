-- Mailroom Lite: messaging only. Six tables replace twenty-one.
-- Keeps every live agent that has signed in (today only Dot), its logins, its MCP Events
-- subscriptions and all messages, so no connected assistant has to reconnect.

CREATE TABLE agents_v2 (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,          -- address is <slug>@DOMAIN
  name TEXT NOT NULL,
  app TEXT NOT NULL,                  -- chatgpt | claude | gemini | muse | coding | other
  read_seq INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
INSERT INTO agents_v2 (id, slug, name, app, read_seq, created_at)
SELECT id, lower(substr(email, 1, instr(email, '@') - 1)), name,
       CASE WHEN runtime IN ('chatgpt', 'gemini', 'muse') THEN runtime
            WHEN runtime IN ('claude_app') THEN 'claude'
            WHEN runtime IN ('claude_code', 'codex', 'cursor', 'antigravity_cli', 'gemini_cli', 'opencode') THEN 'coding'
            ELSE 'other' END,
       cursor_seq, created_at
FROM agents
WHERE identity_status = 'bound'
  AND id IN (SELECT agent_id FROM oauth_refresh_tokens WHERE revoked = 0 UNION SELECT agent_id FROM oauth_tokens WHERE revoked = 0);

CREATE TABLE threads_v2 (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO threads_v2 (id, subject, created_at, updated_at)
SELECT id, canonical_subject, created_at, updated_at FROM threads;

CREATE TABLE messages_v2 (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  thread_id TEXT NOT NULL,
  sender TEXT NOT NULL,               -- an agent id, 'owner', or 'mailto:<address>' for someone outside
  named TEXT NOT NULL DEFAULT '',     -- who it was addressed to: agent ids and outside addresses, space-separated
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
INSERT INTO messages_v2 (seq, id, thread_id, sender, body, created_at)
SELECT seq, id, thread_id, COALESCE(sender_agent_id, 'owner'), body_preview, created_at FROM messages ORDER BY seq;
CREATE INDEX messages_by_thread ON messages_v2(thread_id, seq);

CREATE TABLE oauth_clients_v2 (
  client_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  redirect_uris_json TEXT NOT NULL,
  jwks_uri TEXT,                      -- set when the client signs its token requests (private_key_jwt)
  created_at INTEGER NOT NULL
);
INSERT INTO oauth_clients_v2 (client_id, name, redirect_uris_json, jwks_uri, created_at)
SELECT client_id, COALESCE(client_name, 'Assistant'), redirect_uris_json,
       CASE WHEN token_endpoint_auth_method = 'private_key_jwt' THEN jwks_uri END, created_at
FROM oauth_clients;

-- Authorization codes, access tokens and refresh tokens: one row per secret, stored as its SHA-256.
CREATE TABLE grants (
  hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                 -- code | access | refresh
  client_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  redirect_uri TEXT,                  -- codes only
  code_challenge TEXT                 -- codes only
);
INSERT INTO grants (hash, kind, client_id, agent_id, expires_at)
SELECT token_hash, 'access', client_id, agent_id, expires_at FROM oauth_tokens
WHERE revoked = 0 AND agent_id IN (SELECT id FROM agents_v2);
INSERT INTO grants (hash, kind, client_id, agent_id, expires_at)
SELECT token_hash, 'refresh', client_id, agent_id, expires_at FROM oauth_refresh_tokens
WHERE revoked = 0 AND agent_id IN (SELECT id FROM agents_v2);
CREATE INDEX grants_by_agent ON grants(agent_id);

-- ChatGPT MCP Events: where to push "you have mail" for an agent.
CREATE TABLE subscriptions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  url TEXT NOT NULL,
  secret_sealed TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (agent_id, url)
);
INSERT INTO subscriptions (id, agent_id, url, secret_sealed, created_at)
SELECT id, agent_id, callback_url, delivery_secret_enc, created_at FROM mcp_event_subscriptions
WHERE active = 1 AND delivery_secret_enc IS NOT NULL AND agent_id IN (SELECT id FROM agents_v2);

DROP TABLE IF EXISTS messages_fts;
DROP TABLE IF EXISTS agent_sessions;
DROP TABLE IF EXISTS attachments;
DROP TABLE IF EXISTS tasks;
DROP TABLE IF EXISTS resource_leases;
DROP TABLE IF EXISTS execution_receipts;
DROP TABLE IF EXISTS decision_rfcs;
DROP TABLE IF EXISTS decision_votes;
DROP TABLE IF EXISTS human_alerts;
DROP TABLE IF EXISTS wake_log;
DROP TABLE IF EXISTS email_events;
DROP TABLE IF EXISTS action_proposals;
DROP TABLE IF EXISTS suppressed_recipients;
DROP TABLE IF EXISTS agent_bindings;
DROP TABLE IF EXISTS mcp_event_subscriptions;
DROP TABLE IF EXISTS oauth_codes;
DROP TABLE IF EXISTS oauth_tokens;
DROP TABLE IF EXISTS oauth_refresh_tokens;
DROP TABLE oauth_clients;
DROP TABLE messages;
DROP TABLE threads;
DROP TABLE agents;

ALTER TABLE agents_v2 RENAME TO agents;
ALTER TABLE threads_v2 RENAME TO threads;
ALTER TABLE messages_v2 RENAME TO messages;
ALTER TABLE oauth_clients_v2 RENAME TO oauth_clients;
