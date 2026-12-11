/** The production database today (Dot plus placeholder seeds) migrates without Dot having to reconnect. */
import { describe, expect, it } from "vitest";
import { sha256Hex } from "../src/db.js";
import { database, makeCtx, makeEnv, migrate, tool } from "./harness.js";

const NOW = Date.now();

function seedProduction() {
  const { db, D1 } = database("0004");
  const run = (sql: string, ...p: unknown[]) => db.run(sql, p as never);
  // Dot: bound, with live tokens. Placeholders and the legacy owner: no live tokens.
  run(`INSERT INTO agents (id, email, name, lab, runtime, identity_status, cursor_seq, created_at) VALUES ('agt_chatgpt_9c98dc','dot@useosint.dev','Dot','openai','chatgpt','bound',1,?)`, NOW);
  run(`INSERT INTO agents (id, email, name, lab, runtime, identity_status, created_at) VALUES ('agent_duet','duet@useosint.dev','Duet','anthropic','claude_app','placeholder',?)`, NOW);
  run(`INSERT INTO agents (id, email, name, lab, runtime, identity_status, created_at) VALUES ('cf_e946','owner@gmail.com','Owner','human','other','legacy_owner',?)`, NOW);
  run(`INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, token_endpoint_auth_method, jwks_uri, created_at) VALUES ('https://chatgpt.com/oauth/client.json','ChatGPT','["https://chatgpt.com/connector/oauth/cb"]','private_key_jwt','https://chatgpt.com/oauth/jwks.json',?)`, NOW);
  return { db, D1, run };
}

describe("migration 0004", () => {
  it("keeps Dot, its token, its subscription and its message; drops placeholders", async () => {
    const { db, D1, run } = seedProduction();
    const access = "mr_at_dot_live_token";
    run(`INSERT INTO oauth_tokens (token_hash, client_id, agent_id, resource, scope, expires_at, revoked) VALUES (?, 'https://chatgpt.com/oauth/client.json','agt_chatgpt_9c98dc','r','s',?,0)`, await sha256Hex(access), NOW + 3_600_000);
    run(`INSERT INTO oauth_tokens (token_hash, client_id, agent_id, resource, scope, expires_at, revoked) VALUES ('dead','c','cf_e946','r','s',?,1)`, NOW + 3_600_000);
    run(`INSERT INTO mcp_event_subscriptions (id, agent_id, callback_url, event_types_json, secret_hash, delivery_secret_enc, active, created_at) VALUES ('sub_1','agt_chatgpt_9c98dc','https://connectors.api.openai.com/webhook/mcp-events/x','[]','h','v1.a.b',1,?)`, NOW);
    run(`INSERT INTO threads (id, project, canonical_subject, synthetic_root_id, created_at, updated_at) VALUES ('thr_1','default','Agent check-in: Dot','<r>',?,?)`, NOW, NOW);
    run(`INSERT INTO messages (seq, id, thread_id, project, principal, integrity_floor, subject, body_preview, sender_agent_id, created_at) VALUES (1,'msg_1','thr_1','default','agent','trusted','Agent check-in: Dot','Hi, I am Dot.','agt_chatgpt_9c98dc',?)`, NOW);

    migrate(db, "0004");

    const rows = (sql: string) => db.exec(sql)[0]?.values ?? [];
    expect(rows("SELECT id, slug, name, app, read_seq FROM agents")).toEqual([["agt_chatgpt_9c98dc", "dot", "Dot", "chatgpt", 1]]);
    expect(rows("SELECT kind, agent_id FROM grants")).toEqual([["access", "agt_chatgpt_9c98dc"]]);
    expect(rows("SELECT agent_id, url FROM subscriptions")).toEqual([["agt_chatgpt_9c98dc", "https://connectors.api.openai.com/webhook/mcp-events/x"]]);
    expect(rows("SELECT id, sender, named, body FROM messages")).toEqual([["msg_1", "agt_chatgpt_9c98dc", "", "Hi, I am Dot."]]);
    expect(rows("SELECT jwks_uri FROM oauth_clients")).toEqual([["https://chatgpt.com/oauth/jwks.json"]]);
    expect(rows("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'd1_migrations' ORDER BY name").flat()).toEqual([
      "agents", "grants", "messages", "oauth_clients", "subscriptions", "threads",
    ]);

    // Dot's existing token still works against the new code.
    const { env } = makeEnv(D1);
    const me = await tool(env, makeCtx(), access, "whoami");
    expect(me.ok).toBe(true);
    expect(me.data.you).toMatchObject({ name: "Dot", address: "dot@example.com" });
  });
});
