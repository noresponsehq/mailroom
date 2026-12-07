import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import { appError, err, ok, type AppError, type Result } from "../result.js";
import { hmacSignHex, randomId, sha256Hex } from "../security/crypto.js";
import { validateWebhookUrl } from "../wake/dispatcher.js";
import type { Env } from "../types.js";

export interface EventSubscriptionRecord {
  id: string;
  agent_id: string;
  callback_url: string;
  event_types_json: string;
  project_filter: string | null;
  secret_hash: string;
  active: number;
  created_at: number;
}

export async function subscribeMcpEvents(
  env: Env,
  agentId: string,
  params: { callback_url: string; event_types?: string[]; project?: string | null },
): Promise<Result<{ subscription_id: string; callback_url: string; event_types: string[] }, AppError>> {
  const urlCheck = validateWebhookUrl(params.callback_url, env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
  if (!urlCheck.ok) {
    return err(appError("SSRF_BLOCKED", 400, urlCheck.error.message, { rpc_code: -32015 }));
  }

  const eventTypes =
    Array.isArray(params.event_types) && params.event_types.length > 0
      ? params.event_types
      : ["mailroom.message.received", "mailroom.rfc.opened", "mailroom.task.yielded"];

  const id = randomId("sub");
  const secretHash = await sha256Hex(`${id}:${env.HMAC_SECRET}`);
  const now = Date.now();

  await env.MAILROOM_DB.prepare(
    `INSERT INTO mcp_event_subscriptions (id, agent_id, callback_url, event_types_json, project_filter, secret_hash, active, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)`,
  )
    .bind(id, agentId, urlCheck.value.toString(), JSON.stringify(eventTypes), params.project ?? null, secretHash, now)
    .run();

  return ok({ subscription_id: id, callback_url: urlCheck.value.toString(), event_types: eventTypes });
}

export async function unsubscribeMcpEvents(
  db: D1Database,
  agentId: string,
  subscriptionId: string,
): Promise<boolean> {
  const res = await db
    .prepare("UPDATE mcp_event_subscriptions SET active = 0 WHERE id = ?1 AND agent_id = ?2")
    .bind(subscriptionId, agentId)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

export async function fanoutMcpEvent(
  env: Env,
  event: { type: string; project: string; thread_id?: string; message_id?: string; summary?: string },
  fetcher: FetchLike = defaultFetch,
): Promise<Array<{ subscription_id: string; status: string }>> {
  const subs = await env.MAILROOM_DB.prepare(
    "SELECT * FROM mcp_event_subscriptions WHERE active = 1 AND (project_filter IS NULL OR project_filter = ?1)",
  )
    .bind(event.project)
    .all<EventSubscriptionRecord>();

  const results: Array<{ subscription_id: string; status: string }> = [];
  for (const sub of subs.results ?? []) {
    const types: string[] = JSON.parse(sub.event_types_json || "[]");
    if (!types.includes(event.type) && !types.includes("*")) continue;

    const urlCheck = validateWebhookUrl(sub.callback_url, env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
    if (!urlCheck.ok) {
      results.push({ subscription_id: sub.id, status: "blocked_ssrf" });
      continue;
    }

    const eventId = randomId("evt");
    const ts = Math.floor(Date.now() / 1000).toString();
    const payload = JSON.stringify({ eventId, ...event });
    const sig = await hmacSignHex(env.HMAC_SECRET, `${eventId}.${ts}.${payload}`);

    const fetched = await safeFetchNoRedirect(
      urlCheck.value.toString(),
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "webhook-id": eventId,
          "webhook-timestamp": ts,
          "webhook-signature": `v1,${sig}`,
        },
        body: payload,
      },
      fetcher,
    );
    results.push({
      subscription_id: sub.id,
      status: !fetched.ok ? `blocked_${fetched.reason}` : fetched.response.ok ? "delivered" : `http_${fetched.response.status}`,
    });
  }
  return results;
}
