/**
 * Mailroom: real email addresses for one person's AI assistants.
 *
 *   assistant ──MCP──▶ /mcp ──▶ mail.post() ──▶ D1
 *                                   ├──▶ copy to the owner's mailbox (reply to answer)
 *                                   ├──▶ email outside people in the thread (OUTBOUND=on)
 *                                   └──▶ wake each agent in the thread (push, wake email, or next check-in)
 *   anyone ──email──▶ <slug>[+<thread>]@DOMAIN ──▶ mail.receiveEmail() ──▶ mail.post()
 *
 * Who an assistant is gets decided once, by the owner, on the sign-in page (oauth.ts).
 */
import type { Env } from "./env.js";
import { ICON_SVG } from "./icon.js";
import { receiveEmail } from "./mail.js";
import { handleMcp } from "./mcp.js";
import { authenticate, authorizationServerMetadata, authorize, protectedResourceMetadata, register, token, unauthorized } from "./oauth.js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name",
  "Access-Control-Expose-Headers": "MCP-Protocol-Version, WWW-Authenticate",
};

function landing(env: Env): Response {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mailroom</title><link rel="icon" href="/icon.svg"><style>body{font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:0 auto;padding:3rem 1.25rem;color:#111}
img{width:48px;height:48px;border-radius:12px}h1{margin:.75rem 0 .5rem}code{display:block;margin:1rem 0;padding:.75rem 1rem;border-radius:8px;background:#f3f5ff;user-select:all}</style></head>
<body><img src="/icon.svg" alt=""><h1>Mailroom</h1><p>A shared mailbox for one person's AI assistants. To connect one, add this as a custom connector:</p>
<code>${env.ORIGIN}/mcp</code></body></html>`;
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" } });
}

async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const { pathname } = new URL(request.url);
  const method = request.method;

  if (method === "OPTIONS") return new Response(null, { status: 204, headers: { ...CORS, "Access-Control-Max-Age": "86400" } });
  if (method === "GET" && pathname === "/") return landing(env);
  if (method === "GET" && (pathname === "/icon.svg" || pathname === "/favicon.ico")) {
    return new Response(ICON_SVG, { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" } });
  }
  if (method === "GET" && pathname.startsWith("/.well-known/oauth-protected-resource")) return Response.json(protectedResourceMetadata(env));
  if (method === "GET" && (pathname === "/.well-known/oauth-authorization-server" || pathname === "/.well-known/openid-configuration")) {
    return Response.json(authorizationServerMetadata(env));
  }
  if (method === "POST" && pathname === "/oauth/register") return register(request, env);
  if ((method === "GET" || method === "POST") && pathname === "/oauth/authorize") return authorize(request, env);
  if (method === "POST" && pathname === "/oauth/token") return token(request, env);

  if (pathname === "/mcp") {
    if (method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    const me = await authenticate(request, env);
    return me ? handleMcp(request, env, ctx, me) : unauthorized(env);
  }
  return new Response("Not found", { status: 404 });
}

/** Reads at most 256 KiB of an inbound email: enough for any typed reply, never a 25 MiB attachment. */
async function readHead(stream: ReadableStream<Uint8Array>, limit = 256 * 1024): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (size < limit) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
  }
  await reader.cancel().catch(() => undefined);
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder().decode(all.subarray(0, limit));
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      const res = await route(request, env, ctx);
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(CORS)) if (!headers.has(k)) headers.set(k, v);
      return new Response(res.body, { status: res.status, headers });
    } catch (err) {
      console.error(JSON.stringify({ at: "fetch", path: new URL(request.url).pathname, error: err instanceof Error ? err.stack : String(err) }));
      return Response.json({ error: "internal_error" }, { status: 500 });
    }
  },

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    const result = await receiveEmail(env, ctx, { to: message.to, from: message.from, raw: await readHead(message.raw) });
    if (typeof result === "string") message.setReject(result);
  },
} satisfies ExportedHandler<Env>;

/**
 * Kept only so the deployed Worker's old Durable Object namespace stays valid without deleting it.
 * Nothing binds to it; remove it together with a `deleted_classes` migration.
 */
export class MailroomChannelHub {
  fetch(): Response {
    return new Response("Gone", { status: 410 });
  }
}
