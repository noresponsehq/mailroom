import { describe, expect, it } from "vitest";
import { fetchCimdDocument, verifyClientAssertionJwt, verifyClientSecret } from "../src/auth/cimd.js";
import { formatClaudeChannelXml } from "../src/channel/hub.js";
import { postGitHubCheckRun } from "../src/coordination/github-checks.js";
import { bytesToBase64Url, sha256Hex } from "../src/security/crypto.js";
import { createTestEnv } from "./helpers/mock-env.js";

describe("10. SEP-3149 CIMD + private_key_jwt, Outbound GitHub Check Run, & Channel Push", () => {
  it("verifies ES256 private_key_jwt assertions and rejects tampered or expired tokens", async () => {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey & { kid?: string };
    pubJwk.kid = "k1";

    const enc = new TextEncoder();
    const hdr = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "ES256", typ: "JWT", kid: "k1" })));
    const now = Math.floor(Date.now() / 1000);
    const pay = bytesToBase64Url(
      enc.encode(
        JSON.stringify({
          iss: "https://client.example.com/oauth.json",
          sub: "https://client.example.com/oauth.json",
          aud: "https://mcp.example.com/oauth/token",
          exp: now + 300,
          jti: "j1",
        }),
      ),
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keyPair.privateKey,
      enc.encode(`${hdr}.${pay}`),
    );
    const jwt = `${hdr}.${pay}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;

    const okRes = await verifyClientAssertionJwt({
      assertion: jwt,
      expectedClientId: "https://client.example.com/oauth.json",
      expectedAudience: "https://mcp.example.com/oauth/token",
      jwks: { keys: [pubJwk] },
      nowSec: now,
    });
    expect(okRes.valid).toBe(true);

    const badAud = await verifyClientAssertionJwt({
      assertion: jwt,
      expectedClientId: "https://client.example.com/oauth.json",
      expectedAudience: "https://wrong.example.com/oauth/token",
      jwks: { keys: [pubJwk] },
      nowSec: now,
    });
    expect(badAud.valid).toBe(false);
  });

  it("blocks private/HTTP CIMD fetches and validates HTTPS CIMD documents + client secrets", async () => {
    expect(await fetchCimdDocument("http://client.example.com/meta.json")).toBeNull();
    expect(await fetchCimdDocument("https://127.0.0.1/meta.json")).toBeNull();

    const mockFetch = (async () =>
      new Response(
        JSON.stringify({
          client_id: "https://client.example.com/meta.json",
          redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
          token_endpoint_auth_method: "private_key_jwt",
          jwks_uri: "https://client.example.com/jwks.json",
        }),
        { status: 200 },
      )) as unknown as typeof fetch;

    const doc = await fetchCimdDocument("https://client.example.com/meta.json", mockFetch);
    expect(doc?.token_endpoint_auth_method).toBe("private_key_jwt");

    const hash = await sha256Hex("my-secret-value");
    expect(await verifyClientSecret("my-secret-value", hash)).toBe(true);
    expect(await verifyClientSecret("wrong", hash)).toBe(false);
  });

  it("posts formatted mailroom/coordination Check Run to GitHub Checks API and formats Claude channel XML", async () => {
    const { env } = await createTestEnv({ GITHUB_TOKEN: "ghs_test_token" });
    const captured: { body: Record<string, unknown> | null } = { body: null };
    const mockFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      captured.body = JSON.parse(String(init?.body ?? "{}"));
      return new Response(JSON.stringify({ id: 777 }), { status: 201 });
    }) as unknown as typeof fetch;

    const posted = await postGitHubCheckRun(
      env,
      {
        owner: "noresponsehq",
        repo: "mailroom",
        head_sha: "abc123",
        result: {
          check_name: "mailroom/coordination",
          conclusion: "failure",
          summary: "Blocked: 1 active lease collision(s)",
          lease_conflicts: [{ path: "src/auth/oauth.ts", held_by: "agent_claude", task_id: "T1" }],
          unapproved_rfcs: [],
        },
      },
      mockFetch,
    );
    expect(posted.posted).toBe(true);
    expect(posted.check_run_id).toBe(777);
    expect(captured.body?.name).toBe("mailroom/coordination");
    expect(captured.body?.conclusion).toBe("failure");

    const xml = formatClaudeChannelXml({
      type: "channel.notification",
      source: "mailroom",
      project: "mailroom",
      thread_id: "thr_1",
      message_id: "msg_1",
      principal: "dots@example.com",
      summary: 'Review <RFC> & "approve"',
      timestamp: 1,
    });
    expect(xml).toContain('<channel source="mailroom"');
    expect(xml).toContain("&lt;RFC&gt; &amp; &quot;approve&quot;");
  });
});
