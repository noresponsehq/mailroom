/**
 * MCP Events, the one real push channel: ChatGPT subscribes with a webhook URL and secret, and
 * Mailroom POSTs a signed "you have mail" event to it. https://developers.openai.com/plugins/build/mcp-events
 */
import { randomId, type Agent } from "./db.js";
import type { Env } from "./env.js";
import { base64UrlToBytes, bytesToBase64Url } from "./jwt.js";

export const MESSAGE_EVENT = "mailroom.message.received";

export const EVENT_CATALOG = [
  {
    name: MESSAGE_EVENT,
    description: "Someone wrote to you in Mailroom: a new thread for you, a reply in your thread, or an @mention. Call inbox, then reply with send.",
    delivery: ["webhook"],
    inputSchema: { type: "object", properties: {}, additionalProperties: true },
    payloadSchema: {
      type: "object",
      properties: { thread_id: { type: "string" }, message_id: { type: "string" } },
      required: ["thread_id", "message_id"],
    },
  },
];

interface Subscription {
  id: string;
  agent_id: string;
  url: string;
  secret_sealed: string;
}

export type SubscribeResult =
  | { ok: true; result: { id: string; refreshBefore: null; cursor: string; truncated: false } }
  | { ok: false; code: number; message: string };

/** `whsec_<base64>` → raw key bytes (Standard Webhooks). */
function webhookKey(secret: string): Uint8Array | null {
  if (!secret.startsWith("whsec_")) return null;
  try {
    const bytes = Uint8Array.from(atob(secret.slice(6)), (c) => c.charCodeAt(0));
    return bytes.length >= 24 && bytes.length <= 64 ? bytes : null;
  } catch {
    return null;
  }
}

async function signedPost(url: string, key: Uint8Array, subscriptionId: string, body: string): Promise<Response | null> {
  const id = randomId("evt");
  const ts = Math.floor(Date.now() / 1000).toString();
  const hmacKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, new TextEncoder().encode(`${id}.${ts}.${body}`)));
  return fetch(url, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
    headers: {
      "Content-Type": "application/json",
      "webhook-id": id,
      "webhook-timestamp": ts,
      "webhook-signature": `v1,${btoa(String.fromCharCode(...sig))}`,
      "X-MCP-Subscription-Id": subscriptionId,
    },
    body,
  }).catch(() => null);
}

/** Webhook secrets are stored encrypted with a key derived from HMAC_SECRET. */
async function sealKey(env: Env): Promise<CryptoKey> {
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`mailroom-seal:${env.HMAC_SECRET}`));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function seal(env: Env, plaintext: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await sealKey(env), new TextEncoder().encode(plaintext));
  return `v1.${bytesToBase64Url(iv)}.${bytesToBase64Url(new Uint8Array(ct))}`;
}

async function unseal(env: Env, sealed: string): Promise<string | null> {
  const [v, iv, ct] = sealed.split(".");
  if (v !== "v1" || !iv || !ct) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: base64UrlToBytes(iv) }, await sealKey(env), base64UrlToBytes(ct));
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}

export async function subscribe(env: Env, agent: Agent, params: Record<string, unknown>): Promise<SubscribeResult> {
  const delivery = (params.delivery ?? {}) as { mode?: unknown; url?: unknown; secret?: unknown };
  if (params.name !== MESSAGE_EVENT) return { ok: false, code: -32602, message: `Unknown event. The only event is ${MESSAGE_EVENT}.` };
  const secret = String(delivery.secret ?? "");
  const key = webhookKey(secret);
  const url = String(delivery.url ?? "");
  if ((delivery.mode ?? "webhook") !== "webhook" || !key || !url.startsWith("https://")) {
    return { ok: false, code: -32602, message: "delivery must be {mode: webhook, url: https://…, secret: whsec_…}" };
  }

  // The receiver must echo a signed challenge, proving it wants these events.
  const challenge = randomId("chal");
  const existing = await env.DB.prepare("SELECT id FROM subscriptions WHERE agent_id = ?1 AND url = ?2").bind(agent.id, url).first<{ id: string }>();
  const id = existing?.id ?? randomId("sub");
  const res = await signedPost(url, key, id, JSON.stringify({ type: "verification", challenge }));
  const echoed = res?.ok ? ((await res.json().catch(() => null)) as { challenge?: unknown } | null)?.challenge : null;
  if (echoed !== challenge) return { ok: false, code: -32015, message: "Callback verification failed" };

  await env.DB.prepare(
    `INSERT INTO subscriptions (id, agent_id, url, secret_sealed, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT (agent_id, url) DO UPDATE SET secret_sealed = excluded.secret_sealed`,
  )
    .bind(id, agent.id, url, await seal(env, secret), Date.now())
    .run();
  const latest = await env.DB.prepare("SELECT COALESCE(MAX(seq), 0) AS seq FROM messages").first<{ seq: number }>();
  return { ok: true, result: { id, refreshBefore: null, cursor: String(latest?.seq ?? 0), truncated: false } };
}

export async function unsubscribe(env: Env, agent: Agent, params: Record<string, unknown>): Promise<void> {
  const url = String((params.delivery as { url?: unknown } | undefined)?.url ?? "");
  await env.DB.prepare("DELETE FROM subscriptions WHERE agent_id = ?1 AND (id = ?2 OR url = ?3)")
    .bind(agent.id, String(params.subscription_id ?? params.id ?? ""), url)
    .run();
}

/** Pushes one event to each of the agent's subscriptions. Returns how many were accepted. */
export async function pushEvent(env: Env, agentId: string, data: { thread_id: string; message_id: string; seq: number }): Promise<number> {
  const subs = (await env.DB.prepare("SELECT * FROM subscriptions WHERE agent_id = ?1").bind(agentId).all<Subscription>()).results;
  let delivered = 0;
  for (const sub of subs) {
    const secret = await unseal(env, sub.secret_sealed);
    const key = secret ? webhookKey(secret) : null;
    if (!key) continue;
    const body = JSON.stringify({ eventId: randomId("evt"), name: MESSAGE_EVENT, timestamp: new Date().toISOString(), data, cursor: String(data.seq) });
    const res = await signedPost(sub.url, key, sub.id, body);
    if (res?.status === 410) await env.DB.prepare("DELETE FROM subscriptions WHERE id = ?1").bind(sub.id).run();
    if (res?.ok) delivered++;
  }
  return delivered;
}
