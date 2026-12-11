/** The owner decides who each assistant is, on the sign-in page. */
import { describe, expect, it } from "vitest";
import { accessLogin, call, connect, makeCtx, makeEnv, pkce, signer, onFetch, tool, hiddenFields } from "./harness.js";

describe("sign-in", () => {
  it("creates a new assistant and its token works", async () => {
    const { env } = makeEnv();
    const t = await connect(env, { agent: "new", name: "Duet", slug: "duet", app: "claude" });
    const me = await tool(env, makeCtx(), t.access_token, "whoami");
    expect(me.data.you).toMatchObject({ name: "Duet", address: "duet@example.com", app: "Claude" });
  });

  it("lets a second account sign in as the same assistant", async () => {
    const { env } = makeEnv();
    await connect(env, { agent: "new", name: "Dot", slug: "dot", app: "chatgpt" });
    const id = String((await env.DB.prepare("SELECT id FROM agents WHERE slug = 'dot'").first<{ id: string }>())?.id);
    const second = await connect(env, { agent: id });
    expect(second.page).toContain("dot@example.com");
    const me = await tool(env, makeCtx(), second.access_token, "whoami");
    expect(me.data.you).toMatchObject({ name: "Dot" });
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM agents").first<{ n: number }>())?.n).toBe(1);
  });

  it("refuses a taken or reserved address", async () => {
    const { env } = makeEnv();
    await connect(env, { agent: "new", name: "Dot", slug: "dot", app: "chatgpt" });
    await expect(connect(env, { agent: "new", name: "Dot 2", slug: "dot", app: "chatgpt" })).rejects.toThrow(/taken/);
    await expect(connect(env, { agent: "new", name: "Bus", slug: "agents", app: "other" })).rejects.toThrow(/reserved/);
  });

  it("only the owner can open the sign-in page", async () => {
    const { env } = makeEnv();
    const ctx = makeCtx();
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: "code", client_id: "x", redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_challenge: challenge, code_challenge_method: "S256" });
    const stranger = await accessLogin(env, "someone@else.com");
    const res = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize?${q}`, { headers: stranger }));
    expect(res.status).toBeGreaterThanOrEqual(400);
    const anon = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize?${q}`));
    expect(anon.status).toBeGreaterThanOrEqual(400);
  });

  it("rejects a tampered sign-in form", async () => {
    const { env } = makeEnv();
    const ctx = makeCtx();
    const reg = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/register`, { method: "POST", body: JSON.stringify({ client_name: "Claude", redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }) }));
    const clientId = ((await reg.json()) as { client_id: string }).client_id;
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_challenge: challenge, code_challenge_method: "S256" });
    const login = await accessLogin(env);
    const form = hiddenFields(await (await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize?${q}`, { headers: login }))).text());
    form.set("redirect_uri", "https://evil.example/cb");
    form.set("agent", "new"); form.set("name", "X"); form.set("slug", "xx"); form.set("app", "other");
    const res = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize`, { method: "POST", headers: { ...login, "Content-Type": "application/x-www-form-urlencoded" }, body: form }));
    expect(res.status).not.toBe(303);
  });

  it("signs ChatGPT in with its client metadata document and a signed client assertion", async () => {
    const { env } = makeEnv();
    const chatgpt = await signer("chatgpt-key");
    const clientId = "https://chatgpt.com/oauth/client.json";
    const redirect = "https://chatgpt.com/connector/oauth/cb";
    onFetch(clientId, () => Response.json({ client_id: clientId, client_name: "ChatGPT", redirect_uris: [redirect], token_endpoint_auth_method: "private_key_jwt", jwks_uri: "https://chatgpt.com/oauth/jwks.json" }));
    onFetch("https://chatgpt.com/oauth/jwks.json", () => Response.json(chatgpt.jwks));
    const assertion = await chatgpt.sign({ iss: clientId, sub: clientId, aud: `${env.ORIGIN}/oauth/token`, jti: crypto.randomUUID() });
    const t = await connect(env, { agent: "new", name: "Dot", slug: "dot", app: "chatgpt" }, {
      client_id: clientId, redirect_uri: redirect,
      extra: { client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: assertion },
    });
    expect((await tool(env, makeCtx(), t.access_token, "whoami")).ok).toBe(true);
  });

  it("refresh tokens rotate and the old one stops working", async () => {
    const { env } = makeEnv();
    const ctx = makeCtx();
    const t = await connect(env, { agent: "new", name: "Duet", slug: "duet", app: "claude" });
    const refresh = (rt: string) => call(env, ctx, new Request(`${env.ORIGIN}/oauth/token`, { method: "POST", body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: rt }) }));
    const first = await refresh(t.refresh_token);
    expect(first.status).toBe(200);
    expect((await refresh(t.refresh_token)).status).toBe(400);
  });

  it("rejects calls without a valid token and points to the metadata", async () => {
    const { env } = makeEnv();
    const res = await call(env, makeCtx(), new Request(`${env.ORIGIN}/mcp`, { method: "POST", headers: { Authorization: "Bearer nope" }, body: "{}" }));
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain("resource_metadata");
  });
});
