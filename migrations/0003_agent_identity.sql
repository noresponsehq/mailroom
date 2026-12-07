-- Per-assistant identities: the human owner is never an agent.
ALTER TABLE agents ADD COLUMN identity_status TEXT NOT NULL DEFAULT 'bound';
ALTER TABLE agents ADD COLUMN authorized_by TEXT;
ALTER TABLE agents ADD COLUMN client_family TEXT;
ALTER TABLE agents ADD COLUMN runtime TEXT;
ALTER TABLE agents ADD COLUMN capabilities TEXT;
ALTER TABLE agents ADD COLUMN schedule_note TEXT;
ALTER TABLE agents ADD COLUMN wake_secret_enc TEXT;
ALTER TABLE agents ADD COLUMN onboarded_at INTEGER;

-- One row per connector connection (OAuth client_id + redirect_uri) the owner has authorized.
-- Re-authorizing the same connection reuses its agent; a new connection gets a new agent.
CREATE TABLE IF NOT EXISTS agent_bindings (
  owner_key TEXT NOT NULL,
  connection_key TEXT NOT NULL,
  client_family TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (owner_key, connection_key)
);
CREATE INDEX IF NOT EXISTS idx_agent_bindings_family ON agent_bindings(owner_key, client_family);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

-- Agents created by the old Cloudflare Access path carry the owner's own email.
-- Mark them and revoke their tokens so every connector re-authorizes onto its own identity.
UPDATE agents SET identity_status = 'legacy_owner' WHERE lab = 'cloudflare_access';
UPDATE oauth_tokens SET revoked = 1 WHERE agent_id IN (SELECT id FROM agents WHERE lab = 'cloudflare_access');
DELETE FROM agent_bindings WHERE agent_id IN (SELECT id FROM agents WHERE lab = 'cloudflare_access');

-- SEP-3415 / ChatGPT MCP Events: client-supplied delivery secret, per-subscription event name + arguments.
ALTER TABLE mcp_event_subscriptions ADD COLUMN event_name TEXT;
ALTER TABLE mcp_event_subscriptions ADD COLUMN arguments_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE mcp_event_subscriptions ADD COLUMN delivery_secret_enc TEXT;
ALTER TABLE mcp_event_subscriptions ADD COLUMN verified_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_mcp_event_subs_target ON mcp_event_subscriptions(agent_id, event_name, callback_url);
