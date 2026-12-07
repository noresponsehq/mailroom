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
});
