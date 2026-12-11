/**
 * Test harness: the real Worker against an in-memory SQLite D1, a fake email sender that enforces
 * Cloudflare's header rules, and a fetch stub standing in for Cloudflare Access, ChatGPT and webhooks.
 */
import fs from "node:fs";
import initSqlJs, { type Database } from "sql.js";
import { afterEach, vi } from "vitest";
import type { Env, SendEmail } from "../src/env.js";
import worker from "../src/index.js";
import { bytesToBase64Url } from "../src/jwt.js";

const SQL = await initSqlJs();
const MIGRATIONS = fs.readdirSync("migrations").filter((f) => f.endsWith(".sql")).sort();

function d1(db: Database): D1Database {
  const statement = (sql: string, params: unknown[] = []): D1PreparedStatement => {
    const all = () => {
      const st = db.prepare(sql);
      st.bind(params as never);
      const results: Record<string, unknown>[] = [];
      while (st.step()) results.push(st.getAsObject());
      st.free();
      return { success: true, results, meta: { changes: db.getRowsModified() } };
    };
    return {
      bind: (...p: unknown[]) => statement(sql, p),
      first: async () => all().results[0] ?? null,
      all: async () => all(),
      run: async () => all(),
    } as unknown as D1PreparedStatement;
  };
  return {
    prepare: (sql: string) => statement(sql),
    batch: async (stmts: D1PreparedStatement[]) => Promise.all(stmts.map((s) => s.all())),
  } as unknown as D1Database;
}

/** Applies migrations up to (not including) `stopBefore`; returns the raw SQLite db too. */
export function database(stopBefore?: string): { db: Database; D1: D1Database } {
  const db = new SQL.Database();
  for (const file of MIGRATIONS) {
    if (stopBefore && file >= stopBefore) break;
    db.run(fs.readFileSync(`migrations/${file}`, "utf8").replace(/CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5\(([\s\S]*?)\);/, "CREATE TABLE IF NOT EXISTS messages_fts ($1);").replace(/,\s*tokenize\s*=\s*'[^']*'/, ""));
  }
  return { db, D1: d1(db) };
}

export function migrate(db: Database, from: string): void {
  for (const file of MIGRATIONS.filter((f) => f >= from)) db.run(fs.readFileSync(`migrations/${file}`, "utf8"));
}

export type SentEmail = Parameters<SendEmail["send"]>[0];

export function makeEnv(D1 = database().D1): { env: Env; sent: SentEmail[] } {
  const sent: SentEmail[] = [];
  const env: Env = {
    DB: D1,
    EMAIL: {
      async send(msg) {
        // Cloudflare Email Service rejects the whole send if any header is outside its allowlist.
        for (const name of Object.keys(msg.headers ?? {})) {
          if (!/^(in-reply-to|references|x-.+)$/i.test(name)) throw new Error(`custom header '${name}' is not allowed`);
        }
        sent.push(msg);
        return { messageId: `cf-${sent.length}` };
      },
    },
    HMAC_SECRET: "test-secret-0123456789abcdef0123456789abcdef",
    DOMAIN: "example.com",
    ORIGIN: "https://mcp.example.com",
    OWNER_EMAIL: "harry@gmail.com",
    OWNER_NAME: "Harry",
    ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com",
    ACCESS_AUD: "access-aud",
  };
  return { env, sent };
}

/** Collects work passed to ctx.waitUntil so tests can await deliveries. */
export function makeCtx(): ExecutionContext & { settle(): Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    passThroughOnException: () => undefined,
    props: {},
    settle: async () => {
      while (pending.length) await pending.shift();
    },
  } as unknown as ExecutionContext & { settle(): Promise<void> };
}

/* ---------- Outbound fetch stub ---------- */

type Handler = (req: Request) => Response | Promise<Response>;
const routes = new Map<string, Handler>();
export const outbound: Request[] = [];
export function onFetch(url: string, handler: Handler): void {
  routes.set(url, handler);
}
vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
  const req = new Request(input, init);
  outbound.push(req.clone());
  const handler = routes.get(req.url.split("?")[0] ?? "");
  return handler ? handler(req) : new Response("not stubbed", { status: 599 });
});
afterEach(() => {
  routes.clear();
  outbound.length = 0;
});

/* ---------- Signing keys (Cloudflare Access, ChatGPT) ---------- */

export async function signer(kid: string) {
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = { ...((await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey), kid };
  const enc = (o: unknown) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(o)));
  return {
    jwks: { keys: [jwk] },
    async sign(claims: Record<string, unknown>): Promise<string> {
      const input = `${enc({ alg: "RS256", kid })}.${enc({ exp: Math.floor(Date.now() / 1000) + 300, ...claims })}`;
      const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(input));
      return `${input}.${bytesToBase64Url(new Uint8Array(sig))}`;
    },
  };
}

/** A valid Cloudflare Access login for `email`, with the certs endpoint stubbed. */
export async function accessLogin(env: Env, email = env.OWNER_EMAIL): Promise<Record<string, string>> {
  const access = await signer("access-key");
  onFetch(`https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`, () => Response.json(access.jwks));
  return { "cf-access-jwt-assertion": await access.sign({ iss: `https://${env.ACCESS_TEAM_DOMAIN}`, aud: [env.ACCESS_AUD], email }) };
}

/* ---------- Calling the Worker ---------- */

export async function call(env: Env, ctx: ExecutionContext, req: Request): Promise<Response> {
  return worker.fetch(req, env, ctx);
}

export async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  return { verifier, challenge };
}

export const hiddenFields = (html: string): URLSearchParams =>
  new URLSearchParams([...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1]!, m[2]!.replace(/&amp;/g, "&").replace(/&quot;/g, '"')]));

/** Signs an assistant in the way a person would: open the sign-in page, pick or create, exchange the code. */
export async function connect(
  env: Env,
  choice: { agent: string } | { agent: "new"; name: string; slug: string; app: string },
  client: { client_id: string; redirect_uri: string; extra?: Record<string, string> } = { client_id: "", redirect_uri: "https://claude.ai/api/mcp/auth_callback" },
): Promise<{ access_token: string; refresh_token: string; page: string }> {
  const ctx = makeCtx();
  let clientId = client.client_id;
  if (!clientId) {
    const reg = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/register`, { method: "POST", body: JSON.stringify({ client_name: "Claude", redirect_uris: [client.redirect_uri] }) }));
    clientId = ((await reg.json()) as { client_id: string }).client_id;
  }
  const { verifier, challenge } = await pkce();
  const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: client.redirect_uri, code_challenge: challenge, code_challenge_method: "S256", state: "s1" });
  const login = await accessLogin(env);
  const page = await (await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize?${q}`, { headers: login }))).text();
  const form = hiddenFields(page);
  for (const [k, v] of Object.entries(choice)) form.set(k, v);
  const done = await call(env, ctx, new Request(`${env.ORIGIN}/oauth/authorize`, { method: "POST", headers: { ...login, "Content-Type": "application/x-www-form-urlencoded" }, body: form }));
  const location = new URL(done.headers.get("location") ?? "about:blank");
  if (done.status !== 303) throw new Error(`sign-in failed ${done.status}: ${await done.text()}`);
  const tok = await call(
    env,
    ctx,
    new Request(`${env.ORIGIN}/oauth/token`, {
      method: "POST",
      body: new URLSearchParams({ grant_type: "authorization_code", code: location.searchParams.get("code") ?? "", code_verifier: verifier, redirect_uri: client.redirect_uri, client_id: clientId, ...client.extra }),
    }),
  );
  if (tok.status !== 200) throw new Error(`token failed ${tok.status}: ${await tok.text()}`);
  return { ...((await tok.json()) as { access_token: string; refresh_token: string }), page };
}

let rpcId = 0;
/** One MCP tool call as an assistant. */
export async function tool(env: Env, ctx: ExecutionContext, accessToken: string, name: string, args: Record<string, unknown> = {}) {
  const res = await call(
    env,
    ctx,
    new Request(`${env.ORIGIN}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json", "MCP-Protocol-Version": "2025-11-25" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args } }),
    }),
  );
  const body = (await res.json()) as { result: { structuredContent?: Record<string, unknown>; content: Array<{ text: string }>; isError?: boolean } };
  return { ok: !body.result.isError, data: body.result.structuredContent ?? {}, text: body.result.content[0]?.text ?? "" };
}
