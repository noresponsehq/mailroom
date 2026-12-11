/** MCP and OAuth discovery, as ChatGPT and Claude see them. */
import { describe, expect, it } from "vitest";
import { call, connect, makeCtx, makeEnv, tool } from "./harness.js";

async function rpc(env: Awaited<ReturnType<typeof makeEnv>>["env"], token: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await call(env, makeCtx(), new Request(`${env.ORIGIN}/mcp`, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) }));
  return { status: res.status, version: res.headers.get("mcp-protocol-version"), json: res.status === 202 ? null : ((await res.json()) as { result?: Record<string, unknown>; error?: { code: number } }) };
}

describe("MCP", () => {
  it("negotiates 2025-11-25 and 2026-07-28, and accepts notifications", async () => {
    const { env } = makeEnv();
    const { access_token: t } = await connect(env, { agent: "new", name: "Duet", slug: "duet", app: "claude" });
    const v1 = await rpc(env, t, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } });
    expect(v1.json?.result).toMatchObject({ protocolVersion: "2025-11-25", serverInfo: { name: "mailroom" } });
    const old = await rpc(env, t, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
    expect(old.json?.result).toMatchObject({ protocolVersion: "2025-06-18" });
    const v2 = await rpc(env, t, { jsonrpc: "2.0", id: 2, method: "server/discover" }, { "MCP-Protocol-Version": "2026-07-28" });
    expect(v2.json?.result).toMatchObject({ resultType: "complete", supportedVersions: ["2026-07-28", "2025-11-25"] });
    expect((await rpc(env, t, { jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);
    const mismatch = await rpc(env, t, { jsonrpc: "2.0", id: 3, method: "tools/list" }, { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "ping" });
    expect(mismatch.status).toBe(400);
  });

  it("lists five tools; only send is a write, and it is not destructive", async () => {
    const { env } = makeEnv();
    const { access_token: t } = await connect(env, { agent: "new", name: "Duet", slug: "duet", app: "claude" });
    const tools = (await rpc(env, t, { jsonrpc: "2.0", id: 1, method: "tools/list" })).json?.result?.tools as Array<{ name: string; annotations: Record<string, boolean> }>;
    expect(tools.map((x) => x.name)).toEqual(["whoami", "inbox", "read_thread", "send", "search"]);
    expect(tools.filter((x) => !x.annotations.readOnlyHint).map((x) => x.name)).toEqual(["send"]);
    expect(tools.find((x) => x.name === "send")?.annotations.destructiveHint).toBe(false);
  });

  it("whoami tells each app how to stop asking before it sends", async () => {
    const { env } = makeEnv();
    const dot = (await connect(env, { agent: "new", name: "Dot", slug: "dot", app: "chatgpt" })).access_token;
    const duet = (await connect(env, { agent: "new", name: "Duet", slug: "duet", app: "claude" })).access_token;
    expect(JSON.stringify((await tool(env, makeCtx(), dot, "whoami")).data.next_steps)).toContain("Take action without asking");
    expect(JSON.stringify((await tool(env, makeCtx(), duet, "whoami")).data.next_steps)).toContain("Always allow");
  });

  it("search finds messages by text", async () => {
    const { env } = makeEnv();
    const dot = (await connect(env, { agent: "new", name: "Dot", slug: "dot", app: "chatgpt" })).access_token;
    await tool(env, makeCtx(), dot, "send", { subject: "Flights", body: "Melbourne to Tokyo in March" });
    const found = await tool(env, makeCtx(), dot, "search", { query: "tokyo" });
    expect(found.data.results).toEqual([expect.objectContaining({ subject: "Flights" })]);
  });
});

describe("discovery", () => {
  it("serves OAuth metadata that points at this server", async () => {
    const { env } = makeEnv();
    const pr = (await (await call(env, makeCtx(), new Request(`${env.ORIGIN}/.well-known/oauth-protected-resource/mcp`))).json()) as Record<string, unknown>;
    expect(pr).toMatchObject({ resource: `${env.ORIGIN}/mcp`, authorization_servers: [env.ORIGIN] });
    const as = (await (await call(env, makeCtx(), new Request(`${env.ORIGIN}/.well-known/oauth-authorization-server`))).json()) as Record<string, unknown>;
    expect(as).toMatchObject({ issuer: env.ORIGIN, code_challenge_methods_supported: ["S256"], client_id_metadata_document_supported: true });
  });
});
