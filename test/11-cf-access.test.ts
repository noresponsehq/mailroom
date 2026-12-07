import { describe, expect, it } from "vitest";
import { clearCfAccessJwksCache, verifyCfAccessJwt } from "../src/auth/cf-access.js";
import { authenticateRequest, handleOAuthAuthorize } from "../src/auth/oauth.js";
import { bytesToBase64Url, sha256Base64Url } from "../src/security/crypto.js";
import { createTestEnv } from "./helpers/mock-env.js";
import { submitPicker } from "./helpers/oauth.js";

async function makeSignedAccessJwt(params: {
  privateKey: CryptoKey;
  kid: string;
  iss: string;
  aud: string;
  email: string;
  exp: number;
}): Promise<string> {
  const enc = new TextEncoder();
  const hdr = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid: params.kid })));
  const pay = bytesToBase64Url(
    enc.encode(
      JSON.stringify({
        iss: params.iss,
        sub: "user-123",
        email: params.email,
        aud: [params.aud],
        exp: params.exp,
      }),
    ),
  );
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", params.privateKey, enc.encode(`${hdr}.${pay}`));
  return `${hdr}.${pay}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

describe("11. Default Fail-Closed Cloudflare Access Protection", () => {
  it("fails closed on /oauth/authorize when Cloudflare Access is unconfigured or header is missing", async () => {
    const { env } = await createTestEnv({
      CF_ACCESS_REQUIRED: "true",
      CF_ACCESS_TEAM_DOMAIN: undefined,
      CF_ACCESS_AUD: undefined,
    });

    const r503 = await handleOAuthAuthorize(
      new Request("https://mcp.example.com/oauth/authorize?client_id=c1&redirect_uri=http://localhost/cb&code_challenge=abc"),
      env,
    );
    expect(r503.status).toBe(503);

    const { env: envConfigured } = await createTestEnv({
      CF_ACCESS_REQUIRED: "true",
      CF_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com",
      CF_ACCESS_AUD: "aud_12345",
    });

    const r403 = await handleOAuthAuthorize(
      new Request("https://mcp.example.com/oauth/authorize?client_id=c1&redirect_uri=http://localhost/cb&code_challenge=abc"),
      envConfigured,
    );
    expect(r403.status).toBe(403);
  });

  it("verifies RS256 Cf-Access-Jwt-Assertion against /cdn-cgi/access/certs for both /oauth/authorize and Managed OAuth /mcp", async () => {
    clearCfAccessJwksCache();
    const keyPair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const pubJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey & { kid?: string; alg?: string };
    pubJwk.kid = "cf-key-1";
    pubJwk.alg = "RS256";

    const mockFetch = (async () =>
      new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 })) as unknown as typeof fetch;

    const { env } = await createTestEnv({
      CF_ACCESS_REQUIRED: "true",
      CF_ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com",
      CF_ACCESS_AUD: "aud_mailroom_prod",
    });

    await env.MAILROOM_DB.prepare(
      "INSERT INTO oauth_clients (client_id, redirect_uris_json, token_endpoint_auth_method, created_at) VALUES ('cli_1', '[\"http://127.0.0.1:4000/cb\"]', 'none', 1)",
    ).run();

    const now = Math.floor(Date.now() / 1000);
    const jwt = await makeSignedAccessJwt({
      privateKey: keyPair.privateKey,
      kid: "cf-key-1",
      iss: "https://team.cloudflareaccess.com",
      aud: "aud_mailroom_prod",
      email: "owner@example.com",
      exp: now + 600,
    });

    const verified = await verifyCfAccessJwt(jwt, env, mockFetch, now);
    expect(verified.valid).toBe(true);
    if (verified.valid) expect(verified.identity.email).toBe("owner@example.com");

    const challenge = await sha256Base64Url("verifier_1234567890");
    const authResp = await handleOAuthAuthorize(
      new Request(
        `https://mcp.example.com/oauth/authorize?client_id=cli_1&redirect_uri=${encodeURIComponent(
          "http://localhost:9999/cb",
        )}&code_challenge=${challenge}&code_challenge_method=S256`,
        { headers: { "Cf-Access-Jwt-Assertion": jwt } },
      ),
      env,
      mockFetch,
    );
    // The sign-in page asks which assistant is connecting; the POST needs the same Access session.
    expect(authResp.status).toBe(200);
    const pageHtml = await authResp.text();
    const noAccess = await submitPicker(env, "https://mcp.example.com", pageHtml, { agent: "new", new_slug: "dot", new_name: "Dot" }, {
      handler: (r) => handleOAuthAuthorize(r, env, mockFetch),
    });
    expect(noAccess.status).toBe(403);
    const picked = await submitPicker(env, "https://mcp.example.com", pageHtml, { agent: "new", new_slug: "dot", new_name: "Dot" }, {
      headers: { "Cf-Access-Jwt-Assertion": jwt },
      handler: (r) => handleOAuthAuthorize(r, env, mockFetch),
    });
    expect(picked.status).toBe(303);
    expect(new URL(picked.headers.get("location")!).searchParams.get("iss")).toBe("https://mcp.example.com");

    const directAuth = await authenticateRequest(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
      env,
      mockFetch,
    );
    // A Cloudflare Access browser session is the owner's read-only console, never an agent with the owner's email.
    expect(directAuth?.agent.email).toBe("owner-console@example.com");
    expect(directAuth?.agent.identity_status).toBe("owner_console");

    // The authorization above created the agent the owner named, separate from the owner.
    const created = await env.MAILROOM_DB.prepare("SELECT * FROM agents WHERE authorized_by = ?1 AND id != 'owner_console'")
      .bind("owner@example.com")
      .all<{ email: string; identity_status: string }>();
    expect(created.results.length).toBe(1);
    expect(created.results[0]!.email).toBe("dot@example.com");
    expect(created.results[0]!.identity_status).toBe("bound");
  });
});
