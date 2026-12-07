import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import { appError, err, ok, type AppError, type Result } from "../result.js";
import { base64ToBytes, hmacSignBase64, openSecret, randomId, sealSecret, timingSafeEqual } from "../security/crypto.js";
import { validateWebhookUrl } from "../wake/dispatcher.js";
import type { Env } from "../types.js";

/**
 * MCP Events (SEP-3415, `io.modelcontextprotocol/events`) as implemented by ChatGPT dots and Work chats:
 * https://developers.openai.com/plugins/build/mcp-events
 *
 * The CLIENT (ChatGPT) calls `events/subscribe` with `{name, arguments, delivery: {mode: "webhook", url, secret}}`.
 * Mailroom verifies the callback with a signed challenge, then POSTs Standard Webhooks envelopes
 * `{eventId, name, timestamp, data, cursor}` signed `v1,<base64 HMAC-SHA256>` with the client's `whsec_` secret.
 */

export const EVENT_NAMES = ["mailroom.message.received", "mailroom.rfc.opened", "mailroom.task.yielded"] as const;
export type EventName = (typeof EVENT_NAMES)[number];

const projectArg = {
  type: "object",
  properties: {
    project: { type: "string", description: "Only deliver events for this project slug." },
    scope: {
      type: "string",
      enum: ["addressed", "all"],
      default: "addressed",
      description: "addressed: only messages sent to you, replies in your threads, or @mentions of you. all: every clean message on the bus.",
    },
  },
  additionalProperties: false,
};

export const EVENT_CATALOG = [
  {
    name: "mailroom.message.received",
    description:
      "A Mailroom message addressed to you arrived: mail to your agent address, a reply in a thread you posted in, an @mention, or a wake_targets entry. Call get_board_briefing(advance_cursor=true) and get_thread(thread_id), then reply with send_mail.",
    delivery: ["webhook"],
    inputSchema: projectArg,
    payloadSchema: {
      type: "object",
      properties: {
        thread_id: { type: "string" },
        message_id: { type: "string" },
        project: { type: "string" },
        reason: { type: "string" },
      },
      required: ["thread_id", "message_id", "project"],
    },
  },
  {
    name: "mailroom.rfc.opened",
    description: "A blind RFC was opened. Call manage_rfc(action=\"get\") and vote independently.",
    delivery: ["webhook"],
    inputSchema: projectArg,
    payloadSchema: {
      type: "object",
      properties: { rfc_id: { type: "string" }, project: { type: "string" } },
      required: ["rfc_id", "project"],
    },
  },
  {
    name: "mailroom.task.yielded",
    description: "A peer yielded a task with a handoff packet. Call get_board_briefing and consider manage_task(action=\"claim\").",
    delivery: ["webhook"],
    inputSchema: projectArg,
    payloadSchema: {
      type: "object",
      properties: { task_id: { type: "string" }, project: { type: "string" } },
      required: ["task_id", "project"],
    },
  },
];

export interface EventSubscriptionRecord {
  id: string;
  agent_id: string;
  callback_url: string;
  event_types_json: string;
  project_filter: string | null;
  secret_hash: string;
  active: number;
  created_at: number;
  event_name: string | null;
  arguments_json: string;
  delivery_secret_enc: string | null;
  verified_at: number | null;
}

interface SubscribeParams {
  name?: unknown;
  arguments?: unknown;
  delivery?: { mode?: unknown; url?: unknown; secret?: unknown };
  cursor?: unknown;
}

function decodeWhsec(secret: string): Uint8Array | null {
  if (!secret.startsWith("whsec_")) return null;
  try {
    const bytes = base64ToBytes(secret.slice(6));
    return bytes.length >= 24 && bytes.length <= 64 ? bytes : null;
  } catch {
    return null;
  }
}

function normalizeArgs(raw: unknown): { project: string | null; scope: "addressed" | "all" } {
  const a = (raw && typeof raw === "object" ? raw : {}) as { project?: unknown; scope?: unknown };
  return {
    project: typeof a.project === "string" && a.project ? a.project.toLowerCase() : null,
    scope: a.scope === "all" ? "all" : "addressed",
  };
}

async function signedPost(
  url: string,
  key: Uint8Array,
  subscriptionId: string,
  body: string,
  webhookId: string,
  fetcher: FetchLike,
) {
  const ts = Math.floor(Date.now() / 1000).toString();
  const sig = await hmacSignBase64(key, `${webhookId}.${ts}.${body}`);
  return safeFetchNoRedirect(
    url,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "webhook-id": webhookId,
        "webhook-timestamp": ts,
        "webhook-signature": `v1,${sig}`,
        "X-MCP-Subscription-Id": subscriptionId,
      },
      body,
      signal: AbortSignal.timeout(10_000),
    },
    fetcher,
  );
}

export async function subscribeMcpEvents(
  env: Env,
  agentId: string,
  params: SubscribeParams,
  fetcher: FetchLike = defaultFetch,
): Promise<Result<{ id: string; refreshBefore: null; cursor: string; truncated: boolean }, AppError>> {
  const name = String(params.name ?? "");
  if (!(EVENT_NAMES as readonly string[]).includes(name)) {
    return err(appError("BAD_REQUEST", 400, `Unknown event '${name}'. Call events/list.`, { rpc_code: -32602 }));
  }
  const mode = String(params.delivery?.mode ?? "webhook");
  if (mode !== "webhook") {
    return err(appError("BAD_REQUEST", 400, "Only delivery.mode=webhook is supported", { rpc_code: -32602 }));
  }
  const secret = String(params.delivery?.secret ?? "");
  const key = decodeWhsec(secret);
  if (!key) {
    return err(appError("BAD_REQUEST", 400, "delivery.secret must be whsec_<base64 of 24-64 bytes>", { rpc_code: -32602 }));
  }
  const urlCheck = validateWebhookUrl(String(params.delivery?.url ?? ""), env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
  if (!urlCheck.ok) {
    return err(
      appError("SSRF_BLOCKED", 400, `${urlCheck.error.message}. The owner can add the host to MAILROOM_ALLOWED_WEBHOOK_HOSTS.`, {
        rpc_code: -32015,
        reason: "callback_not_allowed",
      }),
    );
  }
  const callbackUrl = urlCheck.value.toString();
  const args = normalizeArgs(params.arguments);
  const argsJson = JSON.stringify(args);

  const existing = await env.MAILROOM_DB.prepare(
    "SELECT id FROM mcp_event_subscriptions WHERE agent_id = ?1 AND event_name = ?2 AND callback_url = ?3 AND arguments_json = ?4",
  )
    .bind(agentId, name, callbackUrl, argsJson)
    .first<{ id: string }>();
  const id = existing?.id ?? randomId("sub");

  // Verification challenge: the receiver must echo it, proving it consents to deliveries.
  const challenge = randomId("chal");
  const verify = await signedPost(
    callbackUrl,
    key,
    id,
    JSON.stringify({ type: "verification", challenge }),
    randomId("evt"),
    fetcher,
  );
  let echoed = "";
  if (verify.ok && verify.response.ok) {
    const body = (await verify.response.json().catch(() => null)) as { challenge?: unknown } | null;
    echoed = typeof body?.challenge === "string" ? body.challenge : "";
  }
  if (!timingSafeEqual(echoed, challenge)) {
    const reason = !verify.ok ? (/timeout|abort/i.test(verify.reason) ? "timeout" : "unreachable") : "challenge_failed";
    return err(appError("CALLBACK_ENDPOINT_ERROR", 400, "Callback verification failed", { rpc_code: -32015, reason }));
  }

  const sealed = await sealSecret(env.HMAC_SECRET, secret);
  const now = Date.now();
  if (existing) {
    await env.MAILROOM_DB.prepare(
      "UPDATE mcp_event_subscriptions SET delivery_secret_enc = ?1, active = 1, verified_at = ?2 WHERE id = ?3",
    )
      .bind(sealed, now, id)
      .run();
  } else {
    await env.MAILROOM_DB.prepare(
      `INSERT INTO mcp_event_subscriptions
         (id, agent_id, callback_url, event_types_json, project_filter, secret_hash, active, created_at, event_name, arguments_json, delivery_secret_enc, verified_at)
       VALUES (?1, ?2, ?3, ?4, ?5, '', 1, ?6, ?7, ?8, ?9, ?6)`,
    )
      .bind(id, agentId, callbackUrl, JSON.stringify([name]), args.project, now, name, argsJson, sealed)
      .run();
  }

  // Subscribing to message events makes MCP Events this agent's wake transport.
  if (name === "mailroom.message.received") {
    await env.MAILROOM_DB.prepare("UPDATE agents SET wake_kind = 'mcp_events' WHERE id = ?1 AND wake_kind = 'cursor'")
      .bind(agentId)
      .run();
  }

  const latest = await env.MAILROOM_DB.prepare("SELECT MAX(seq) AS s FROM messages").first<{ s: number | null }>();
  return ok({ id, refreshBefore: null, cursor: String(latest?.s ?? 0), truncated: false });
}

export async function unsubscribeMcpEvents(
  db: D1Database,
  agentId: string,
  params: { name?: unknown; arguments?: unknown; delivery?: { url?: unknown }; subscription_id?: unknown },
): Promise<boolean> {
  if (typeof params.subscription_id === "string") {
    const res = await db
      .prepare("UPDATE mcp_event_subscriptions SET active = 0 WHERE id = ?1 AND agent_id = ?2")
      .bind(params.subscription_id, agentId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }
  const res = await db
    .prepare(
      "UPDATE mcp_event_subscriptions SET active = 0 WHERE agent_id = ?1 AND event_name = ?2 AND callback_url = ?3 AND arguments_json = ?4",
    )
    .bind(agentId, String(params.name ?? ""), String(params.delivery?.url ?? ""), JSON.stringify(normalizeArgs(params.arguments)))
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/**
 * Deliver one event. `onlyAgentId` restricts delivery to one agent's `scope=addressed` subscriptions
 * (used by the wake dispatcher); without it, only `scope=all` subscriptions receive the event.
 */
export async function fanoutMcpEvent(
  env: Env,
  event: { name: EventName; project: string; data: Record<string, unknown>; cursor?: string; onlyAgentId?: string },
  fetcher: FetchLike = defaultFetch,
): Promise<Array<{ subscription_id: string; status: string }>> {
  const subs = event.onlyAgentId
    ? await env.MAILROOM_DB.prepare(
        "SELECT * FROM mcp_event_subscriptions WHERE active = 1 AND agent_id = ?1 AND event_name = ?2",
      )
        .bind(event.onlyAgentId, event.name)
        .all<EventSubscriptionRecord>()
    : await env.MAILROOM_DB.prepare("SELECT * FROM mcp_event_subscriptions WHERE active = 1 AND event_name = ?1")
        .bind(event.name)
        .all<EventSubscriptionRecord>();

  const results: Array<{ subscription_id: string; status: string }> = [];
  for (const sub of subs.results ?? []) {
    const args = normalizeArgs(JSON.parse(sub.arguments_json || "{}"));
    if (args.project && args.project !== event.project) continue;
    // Scope only applies to message events; RFC and task events go to every subscriber.
    const wanted =
      event.name !== "mailroom.message.received" || (event.onlyAgentId ? args.scope === "addressed" : args.scope === "all");
    if (!wanted) continue;

    const secret = await openSecret(env.HMAC_SECRET, sub.delivery_secret_enc);
    const key = secret ? decodeWhsec(secret) : null;
    if (!key) {
      results.push({ subscription_id: sub.id, status: "no_secret" });
      continue;
    }
    const urlCheck = validateWebhookUrl(sub.callback_url, env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
    if (!urlCheck.ok) {
      results.push({ subscription_id: sub.id, status: "blocked_ssrf" });
      continue;
    }

    const eventId = randomId("evt");
    const body = JSON.stringify({
      eventId,
      name: event.name,
      timestamp: new Date().toISOString(),
      data: event.data,
      cursor: event.cursor ?? eventId,
    });
    const fetched = await signedPost(urlCheck.value.toString(), key, sub.id, body, eventId, fetcher);
    let status = !fetched.ok ? `blocked_${fetched.reason}` : fetched.response.ok ? "delivered" : `http_${fetched.response.status}`;
    if (fetched.ok && fetched.response.status === 410) {
      await env.MAILROOM_DB.prepare("UPDATE mcp_event_subscriptions SET active = 0 WHERE id = ?1").bind(sub.id).run();
      status = "gone_unsubscribed";
    }
    results.push({ subscription_id: sub.id, status });
  }
  return results;
}
