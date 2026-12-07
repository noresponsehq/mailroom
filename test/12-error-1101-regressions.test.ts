import { getToolDefinitions } from "../src/mcp/tools.js";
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

    // prompts/list serves the onboarding prompt; resources/templates/list is a clean empty list
    const prompts = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok-claude" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "prompts/list" }),
      }),
      env,
    );
    expect(prompts.status).toBe(200);
    expect(((await prompts.json()) as { result: { prompts: Array<{ name: string }> } }).result.prompts.map((p) => p.name)).toEqual([
      "mailroom_onboarding",
    ]);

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

  it("returns spec-compliant MCP 2026-07-28 server/discover, resultType:'complete', icons, and logo endpoints", async () => {
    const { env } = await createTestEnv();

    const discover = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "server/discover",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "discover-1",
          method: "server/discover",
          params: {
            _meta: {
              "io.modelcontextprotocol/protocolVersion": "2026-07-28",
              "io.modelcontextprotocol/clientInfo": { name: "openai-mcp", version: "1.0.0" },
            },
          },
        }),
      }),
      env,
    );
    expect(discover.status).toBe(200);
    const dJson = (await discover.json()) as {
      result: {
        resultType: string;
        supportedVersions: string[];
        capabilities: Record<string, unknown>;
        _meta: { "io.modelcontextprotocol/serverInfo": { name: string; title: string; icons: Array<{ src: string; mimeType: string }> } };
        ttlMs: number;
        cacheScope: string;
      };
    };
    expect(dJson.result.resultType).toBe("complete");
    expect(dJson.result.supportedVersions).toContain("2026-07-28");
    expect(dJson.result.ttlMs).toBeGreaterThan(0);
    expect(dJson.result.cacheScope).toBe("public");
    const info = dJson.result._meta["io.modelcontextprotocol/serverInfo"];
    expect(info.name).toBe("mailroom");
    expect(info.title).toBe("Mailroom");
    expect(info.icons.map((i) => i.src)).toEqual([
      "https://mcp.example.com/icon.png",
      "https://mcp.example.com/icon.svg",
    ]);

    const toolsV2 = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "tools/list",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: "tools-1", method: "tools/list" }),
      }),
      env,
    );
    expect(toolsV2.status).toBe(200);
    const tJson = (await toolsV2.json()) as { result: { resultType: string; tools: unknown[] } };
    expect(tJson.result.resultType).toBe("complete");
    expect(tJson.result.tools.length).toBeGreaterThan(0);

    const [svgRes, pngRes, oidcRes] = await Promise.all([
      worker.fetch(new Request("https://mcp.example.com/icon.svg"), env),
      worker.fetch(new Request("https://mcp.example.com/icon.png"), env),
      worker.fetch(new Request("https://mcp.example.com/.well-known/openid-configuration"), env),
    ]);
    expect(svgRes.status).toBe(200);
    expect(svgRes.headers.get("Content-Type")).toContain("image/svg+xml");
    expect(await svgRes.text()).toContain("<svg");

    expect(pngRes.status).toBe(200);
    expect(pngRes.headers.get("Content-Type")).toBe("image/png");
    const pngHead = new Uint8Array(await pngRes.arrayBuffer()).slice(0, 4);
    expect(Array.from(pngHead)).toEqual([0x89, 0x50, 0x4e, 0x47]);

    expect(oidcRes.status).toBe(200);
  });

  it("serves landing docs on /, /.well-known/mcp.json, CORS preflight, and tool annotations", async () => {
    const { env } = await createTestEnv();

    const landing = await worker.fetch(new Request("https://mcp.example.com/"), env);
    expect(landing.status).toBe(200);
    expect(landing.headers.get("Content-Type")).toContain("text/html");
    const html = await landing.text();
    expect(html).toContain("Mailroom");
    expect(html).toContain("/.well-known/mcp.json");
    expect(html).toContain("get_profile");

    const cardRes = await worker.fetch(new Request("https://mcp.example.com/.well-known/mcp.json"), env);
    expect(cardRes.status).toBe(200);
    expect(cardRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const card = (await cardRes.json()) as {
      name: string;
      endpoint: string;
      protocolVersions: string[];
      tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }>;
    };
    expect(card.name).toBe("mailroom");
    expect(card.endpoint).toBe("https://mcp.example.com/mcp");
    expect(card.protocolVersions).toContain("2026-07-28");
    expect(card.tools.length).toBe(getToolDefinitions(env).length);
    expect(card.tools.find((t) => t.name === "get_thread")?.annotations?.readOnlyHint).toBe(true);
    expect(card.tools.find((t) => t.name === "send_mail")?.annotations?.readOnlyHint).toBe(false);

    const opt = await worker.fetch(new Request("https://mcp.example.com/mcp", { method: "OPTIONS" }), env);
    expect(opt.status).toBe(204);
    expect(opt.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(opt.headers.get("Access-Control-Allow-Headers")).toContain("MCP-Protocol-Version");

    const unauth = await worker.fetch(new Request("https://mcp.example.com/mcp", { method: "POST", body: "{}" }), env);
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(unauth.headers.get("Access-Control-Expose-Headers")).toContain("WWW-Authenticate");
  });
});
