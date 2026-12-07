import { describe, expect, it } from "vitest";
import { clearCfAccessJwksCache, extractCfAccessJwt, verifyCfAccessJwt } from "../src/auth/cf-access.js";
import { ensureAgentExists, handleOAuthAuthorize, handleOAuthToken } from "../src/auth/oauth.js";
import worker from "../src/index.js";
import { bytesToBase64Url } from "../src/security/crypto.js";
import { safeFetchNoRedirect } from "../src/security/safe-fetch.js";
import { createTestEnv } from "./helpers/mock-env.js";

function makeFakeRs256Jwt(iss: string, aud: string, email: string): string {
  const enc = new TextEncoder();
  const h = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "RS256", kid: "k1" })));
  const p = bytesToBase64Url(
    enc.encode(JSON.stringify({ iss, sub: "u1", email, aud: [aud], exp: Math.floor(Date.now() / 1000) + 600 })),
  );
  return `${h}.${p}.AAAA`;
}

describe("12. Error 1101 Regressions & Uncaught Exception Hardening", () => {
  it("never passes redirect:'error' (workerd 1101) and blocks 3xx redirects via redirect:'manual'", async () => {
    let seenRedirect: string | undefined;
    const workerdStrictFetch = async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenRedirect = init?.redirect;
      if (init?.redirect === "error") {
        throw new TypeError('Invalid redirect value. Use "follow" or "manual".');
      }
      return new Response(null, { status: 302, headers: { Location: "http://169.254.169.254/" } });
    };

    const res = await safeFetchNoRedirect("https://example.com/certs", {}, workerdStrictFetch);
    expect(seenRedirect).toBe("manual");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toBe("redirect_blocked_302");
  });

  it("handles JWKS fetch failures and malformed CF_Authorization cookies without throwing", async () => {
    clearCfAccessJwksCache();
    expect(extractCfAccessJwt(new Request("https://mcp.example.com/", { headers: { Cookie: "CF_Authorization=%ZZ%invalid" } }))).toBeNull();

    const failingFetch = async () => new Response("upstream error", { status: 502 });
    const jwt = makeFakeRs256Jwt("https://team.cloudflareaccess.com", "aud_1", "owner@example.com");
    const check = await verifyCfAccessJwt(
      jwt,
      { CF_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com", CF_ACCESS_AUD: "aud_1" },
      failingFetch,
    );
    expect(check.valid).toBe(false);
    if (!check.valid) expect(check.reason).toBe("jwks_http_502");
  });

  it("resolves existing agents by email without UNIQUE constraint failure", async () => {
    const { env } = await createTestEnv();
    const a1 = await ensureAgentExists(env.MAILROOM_DB, {
      id: "agent_duet",
      email: "duet@example.com",
      name: "Claude Duet",
      lab: "anthropic",
    });
    const a2 = await ensureAgentExists(env.MAILROOM_DB, {
      id: "cf_different_sub_id",
      email: "DUET@EXAMPLE.COM",
      name: "Duplicate Email Caller",
      lab: "cloudflare_access",
    });
    expect(a2.id).toBe(a1.id);
    expect(a2.email).toBe("duet@example.com");
  });

  it("returns clean 400/401 JSON on malformed redirect_uri, JSON token body, or invalid Basic auth base64", async () => {
    const { env } = await createTestEnv();

    const badRedirect = await handleOAuthAuthorize(
      new Request("https://mcp.example.com/oauth/authorize?client_id=c1&redirect_uri=not-a-url&code_challenge=abc"),
      env,
    );
    expect(badRedirect.status).toBe(400);

    const badJson = await handleOAuthToken(
      new Request("https://mcp.example.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{not-json",
      }),
      env,
    );
    expect(badJson.status).toBe(400);

    const brokenDbEnv = { ...env, MAILROOM_DB: { prepare() { throw new Error("simulated_db_crash"); } } as unknown as D1Database };
    const caught500 = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { Authorization: "Bearer unknown-tok" },
        body: "{}",
      }),
      brokenDbEnv,
    );
    expect(caught500.status).toBe(500);
    const body = (await caught500.json()) as { error: string };
    expect(body.error).toBe("internal_error");
  });

  it("supports Streamable HTTP MCP handshake (notifications/initialized 202, version negotiation, GET 405, DELETE 204, path-scoped PRM)", async () => {
    const { env } = await createTestEnv();

    // Path-scoped RFC 9728 Protected Resource Metadata
    const prm = await worker.fetch(new Request("https://mcp.example.com/.well-known/oauth-protected-resource/mcp"), env);
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string };
    expect(prmJson.resource).toBe("https://mcp.example.com/mcp");

    // GET /mcp returns 405 Method Not Allowed per MCP Streamable HTTP spec
    const getMcp = await worker.fetch(new Request("https://mcp.example.com/mcp", { method: "GET" }), env);
    expect(getMcp.status).toBe(405);
    expect(getMcp.headers.get("Allow")).toContain("POST");

    // DELETE /mcp requires auth and returns 204
    const delUnauth = await worker.fetch(new Request("https://mcp.example.com/mcp", { method: "DELETE" }), env);
    expect(delUnauth.status).toBe(401);
    const delAuth = await worker.fetch(
      new Request("https://mcp.example.com/mcp", { method: "DELETE", headers: { Authorization: "Bearer tok-claude" } }),
      env,
    );
    expect(delAuth.status).toBe(204);

    // initialize negotiates client-requested supported version (e.g. 2025-06-18)
    const init = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok-claude" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "chatgpt", version: "1.0" } },
        }),
      }),
      env,
    );
    expect(init.status).toBe(200);
    const initJson = (await init.json()) as { result: { protocolVersion: string } };
    expect(initJson.result.protocolVersion).toBe("2025-06-18");

    // notifications/initialized returns 202 Accepted with empty body
    const notif = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok-claude" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      }),
      env,
    );
    expect(notif.status).toBe(202);
    expect(await notif.text()).toBe("");

    // prompts/list and resources/templates/list return clean empty lists
    const prompts = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok-claude" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "prompts/list" }),
      }),
      env,
    );
    expect(prompts.status).toBe(200);
    expect(((await prompts.json()) as { result: { prompts: unknown[] } }).result.prompts).toEqual([]);

    const templates = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok-claude" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "resources/templates/list" }),
      }),
      env,
    );
    expect(templates.status).toBe(200);
    expect(((await templates.json()) as { result: { resourceTemplates: unknown[] } }).result.resourceTemplates).toEqual([]);
  });
});
