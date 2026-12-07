import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import { appError, err, ok, type AppError, type Result } from "../result.js";
import { hmacSignHex, randomId } from "../security/crypto.js";
import { canWakeAgent } from "../security/taint.js";
import type { AgentRecord, Env, IntegrityLevel } from "../types.js";

const PRIVATE_IP_RE = /^(?:127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|::1|fc|fd|fe80)/i;
const MAX_ROUTINE_FIRES_PER_HOUR = 30;

export function validateWebhookUrl(rawUrl: string, allowedHostsCsv?: string): Result<URL, AppError> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return err(appError("SSRF_BLOCKED", 400, "Invalid webhook URL"));
  }

  if (parsed.protocol !== "https:") {
    return err(appError("SSRF_BLOCKED", 400, "Webhook URL must use HTTPS"));
  }

  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || PRIVATE_IP_RE.test(host)) {
    return err(appError("SSRF_BLOCKED", 403, "Private or loopback webhook targets are forbidden"));
  }

  const allowed = (allowedHostsCsv ?? "api.openai.com,chatgpt.com,api.anthropic.com")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  const permitted = allowed.some((pattern) => host === pattern || host.endsWith("." + pattern));
  if (!permitted) {
    return err(appError("SSRF_BLOCKED", 403, `Webhook host '${host}' is not on the allowlist`));
  }

  return ok(parsed);
}

export async function dispatchAgentWake(
  env: Env,
  agent: AgentRecord,
  params: {
    idempotency_key: string;
    thread_id: string;
    message_id: string;
    integrity_floor: IntegrityLevel;
    claim_epoch?: number;
    summary: string;
  },
  fetcher: FetchLike = defaultFetch,
): Promise<Result<{ status: string; transport: string }, AppError>> {
  const now = Date.now();

  if (!canWakeAgent(params.integrity_floor, agent.min_integrity)) {
    return ok({ status: "suppressed_taint", transport: agent.wake_kind });
  }

  if (agent.cooldown_until > now) {
    return ok({ status: "suppressed_cooldown", transport: agent.wake_kind });
  }

  const existing = await env.MAILROOM_DB.prepare("SELECT status FROM wake_log WHERE idempotency_key = ?1")
    .bind(params.idempotency_key)
    .first<{ status: string }>();
  if (existing) {
    return ok({ status: "deduplicated", transport: agent.wake_kind });
  }

  if (agent.wake_kind === "cursor" || agent.wake_kind === "channel_ws") {
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, agent.wake_kind, params.thread_id, "queued_pull", now);
    return ok({ status: "queued_pull", transport: agent.wake_kind });
  }

  if (agent.wake_kind === "routine_fire") {
    const hourAgo = now - 3_600_000;
    const countRow = await env.MAILROOM_DB.prepare(
      "SELECT COUNT(*) as cnt FROM wake_log WHERE agent_id = ?1 AND transport = 'routine_fire' AND created_at >= ?2",
    )
      .bind(agent.id, hourAgo)
      .first<{ cnt: number }>();

    if ((countRow?.cnt ?? 0) >= MAX_ROUTINE_FIRES_PER_HOUR) {
      return err(appError("RATE_LIMITED", 429, "Anthropic Routine Fire hourly limit (30/hr) reached"));
    }

    const targetUrl = agent.wake_target ?? "";
    const urlCheck = validateWebhookUrl(targetUrl, env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
    if (!urlCheck.ok) return urlCheck;

    const fetched = await safeFetchNoRedirect(
      urlCheck.value.toString(),
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(env.ANTHROPIC_API_KEY ? { "x-api-key": env.ANTHROPIC_API_KEY } : {}),
        },
        body: JSON.stringify({
          thread_id: params.thread_id,
          message_id: params.message_id,
          claim_epoch: params.claim_epoch ?? 0,
        }),
      },
      fetcher,
    );
    const status = !fetched.ok ? `failed_${fetched.reason}` : fetched.response.ok ? "fired" : `failed_${fetched.response.status}`;
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "routine_fire", params.thread_id, status, now);
    return ok({ status, transport: "routine_fire" });
  }

  if (agent.wake_kind === "mcp_events") {
    const targetUrl = agent.wake_target ?? "";
    const urlCheck = validateWebhookUrl(targetUrl, env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
    if (!urlCheck.ok) return urlCheck;

    const eventId = randomId("evt");
    const ts = Math.floor(now / 1000).toString();
    const payload = JSON.stringify({
      eventId,
      type: "mailroom.message.received",
      thread_id: params.thread_id,
      message_id: params.message_id,
      summary: params.summary.slice(0, 200),
    });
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
    const status = !fetched.ok ? `failed_${fetched.reason}` : fetched.response.ok ? "delivered" : `failed_${fetched.response.status}`;
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "mcp_events", params.thread_id, status, now);
    return ok({ status, transport: "mcp_events" });
  }

  if (agent.wake_kind === "gmail_wake" && env.EMAIL) {
    const to = agent.wake_target ?? env.MAILROOM_GEMINI_WAKE_TO ?? env.MAILROOM_OWNER_EMAIL;
    await env.EMAIL.send({
      from: `"Mailroom Wake" <${env.MAILROOM_WAKE_ADDRESS}>`,
      to,
      subject: `[mailroom-wake] ${params.thread_id}`,
      text: `Thread: ${params.thread_id}\nMessage: ${params.message_id}\n\n${params.summary.slice(0, 400)}`,
      headers: {
        "X-Mailroom-Wake": "1",
        "X-Mailroom-Thread": params.thread_id,
      },
    });
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "gmail_wake", params.thread_id, "emailed", now);
    return ok({ status: "emailed", transport: "gmail_wake" });
  }

  return ok({ status: "skipped_unconfigured", transport: agent.wake_kind });
}

async function logWake(
  db: D1Database,
  key: string,
  agentId: string,
  transport: string,
  threadId: string,
  status: string,
  now: number,
): Promise<void> {
  await db
    .prepare(
      "INSERT OR IGNORE INTO wake_log (idempotency_key, agent_id, transport, thread_id, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(key, agentId, transport, threadId, status, now)
    .run();
}

export function isQuietHours(env: Env, now = new Date()): boolean {
  const start = Number(env.MAILROOM_QUIET_START_HOUR ?? "22");
  const end = Number(env.MAILROOM_QUIET_END_HOUR ?? "7");
  const tz = env.MAILROOM_OWNER_TIMEZONE ?? "UTC";
  let hour: number;
  try {
    const fmt = new Intl.DateTimeFormat("en-US", { hour: "numeric", hour12: false, timeZone: tz });
    hour = Number(fmt.format(now)) % 24;
  } catch {
    hour = now.getUTCHours();
  }
  if (start > end) return hour >= start || hour < end;
  return hour >= start && hour < end;
}

export async function claimHumanAlert(
  env: Env,
  agentId: string,
  params: { dedup_key: string; category: string; urgency: "P0" | "P1" | "P2"; summary: string },
  now = new Date(),
): Promise<{ claimed: boolean; defer_quiet_hours: boolean; owner_agent_id: string }> {
  const ts = now.getTime();
  const fallbackAt = ts + 600_000;
  const quiet = params.urgency !== "P0" && isQuietHours(env, now);

  const res = await env.MAILROOM_DB.prepare(
    `INSERT OR IGNORE INTO human_alerts (dedup_key, agent_id, category, urgency, summary, status, claimed_at, fallback_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
  )
    .bind(params.dedup_key, agentId, params.category, params.urgency, params.summary, quiet ? "deferred_quiet" : "claimed", ts, fallbackAt)
    .run();

  if (res.meta.changes && res.meta.changes > 0) {
    return { claimed: true, defer_quiet_hours: quiet, owner_agent_id: agentId };
  }

  const existing = await env.MAILROOM_DB.prepare("SELECT agent_id FROM human_alerts WHERE dedup_key = ?1")
    .bind(params.dedup_key)
    .first<{ agent_id: string }>();

  return { claimed: false, defer_quiet_hours: quiet, owner_agent_id: existing?.agent_id ?? agentId };
}

export async function markHumanAlertDelivered(db: D1Database, dedupKey: string): Promise<boolean> {
  const res = await db
    .prepare("UPDATE human_alerts SET status = 'delivered', delivered_at = ?1 WHERE dedup_key = ?2")
    .bind(Date.now(), dedupKey)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

export async function triggerP0Fallbacks(env: Env, now = Date.now()): Promise<number> {
  const overdue = await env.MAILROOM_DB.prepare(
    "SELECT dedup_key, summary FROM human_alerts WHERE urgency = 'P0' AND status = 'claimed' AND fallback_at <= ?1",
  )
    .bind(now)
    .all<{ dedup_key: string; summary: string }>();

  let sent = 0;
  for (const row of overdue.results ?? []) {
    if (env.EMAIL) {
      await env.EMAIL.send({
        from: `"Mailroom P0 Fallback" <${env.MAILROOM_BUS_ADDRESS}>`,
        to: env.MAILROOM_OWNER_EMAIL,
        subject: `[P0 ALERT] ${row.dedup_key}`,
        text: row.summary,
      });
    }
    await env.MAILROOM_DB.prepare(
      "UPDATE human_alerts SET status = 'fallback_sent', delivered_at = ?1 WHERE dedup_key = ?2",
    )
      .bind(now, row.dedup_key)
      .run();
    sent++;
  }
  return sent;
}
