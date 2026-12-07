import { describe, expect, it } from "vitest";
import worker from "../src/index.js";
import { sha256Base64Url } from "../src/security/crypto.js";
import { BOARD_HTML, BOARD_RESOURCE_URI } from "../src/ui/board.js";
import { createTestEnv } from "./helpers/mock-env.js";
import { submitPicker } from "./helpers/oauth.js";

describe("03. Unified OAuth 2.1 + Dual-Dialect MCP + SEP-1865 Board", () => {
  it("completes OAuth 2.1 DCR + PKCE S256 + RFC 9207 iss + loopback port-agnostic redirect", async () => {
    const { env } = await createTestEnv();
    await env.MAILROOM_DB.prepare(
      "INSERT INTO agents (id, email, name, lab, created_at) VALUES ('agent_default', 'default@example.com', 'Default', 'anthropic', 1)",
    ).run();

    const metaRes = await worker.fetch(new Request("https://mcp.example.com/.well-known/oauth-authorization-server"), env);
    const meta = (await metaRes.json()) as Record<string, unknown>;
    expect(meta.client_id_metadata_document_supported).toBe(true);
    expect(meta.authorization_response_iss_parameter_supported).toBe(true);
    expect((meta.token_endpoint_auth_methods_supported as string[])[0]).toBe("none");

    const regRes = await worker.fetch(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:4321/callback"] }),
      }),
      env,
    );
    const client = (await regRes.json()) as { client_id: string };

    const verifier = "pkce_verifier_secret_string_1234567890";
    const challenge = await sha256Base64Url(verifier);

    const authRes = await worker.fetch(
      new Request(
        `https://mcp.example.com/oauth/authorize?client_id=${client.client_id}&redirect_uri=${encodeURIComponent(
          "http://localhost:9999/callback",
        )}&code_challenge=${challenge}&code_challenge_method=S256&state=xyz`,
      ),
      env,
    );
    // The owner is asked which agent is connecting; the connection is bound to the one they pick.
    expect(authRes.status).toBe(200);
    const picked = await submitPicker(env, "https://mcp.example.com", await authRes.text(), { agent: "agent_default" });
    expect(picked.status).toBe(303);
    const loc = new URL(picked.headers.get("location")!);
    expect(loc.searchParams.get("iss")).toBe("https://mcp.example.com");
    const code = loc.searchParams.get("code")!;

    const tokRes = await worker.fetch(
      new Request("https://mcp.example.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: "http://localhost:9999/callback",
          resource: "https://mcp.example.com/mcp",
        }),
      }),
      env,
    );
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string };
    expect(tok.access_token).toMatch(/^mr_tok_/);
  });

  it("enforces 2026-07-28 HeaderMismatch (-32020) and serves 2025-11-25 session compatibility + <25 KiB SEP-1865 UI", async () => {
    const { env } = await createTestEnv();

    const mismatch = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "tools/list",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_profile" } }),
      }),
      env,
    );
    expect(mismatch.status).toBe(400);
    const errBody = (await mismatch.json()) as { error: { code: number } };
    expect(errBody.error.code).toBe(-32020);

    const v2Call = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "tools/call",
          "Mcp-Name": "get_profile",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_profile", arguments: {} } }),
      }),
      env,
    );
    const v2Json = (await v2Call.json()) as { result: { resultType?: string } };
    expect(v2Json.result.resultType).toBe("complete");

    const v1Init = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize" }),
      }),
      env,
    );
    expect(v1Init.headers.get("Mcp-Session-Id")).toBeTruthy();

    const resRead = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-claude",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: BOARD_RESOURCE_URI } }),
      }),
      env,
    );
    const resJson = (await resRead.json()) as { result: { contents: Array<{ mimeType: string; text: string }> } };
    expect(resJson.result.contents[0]?.mimeType).toBe("text/html;profile=mcp-app");
    expect(Buffer.byteLength(BOARD_HTML, "utf8")).toBeLessThan(25 * 1024);
  });
});
