import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import { appError, err, ok, type AppError, type Result } from "../result.js";
import { openSecret } from "../security/crypto.js";
import { fanoutMcpEvent } from "../mcp/events.js";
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

export const ROUTINE_FIRE_URL_RE = /^https:\/\/api\.anthropic\.com\/v1\/claude_code\/routines\/trig_[A-Za-z0-9_-]+\/fire$/;

/** Plain-text wake prompt. Carries only ids, never message content, so a wake cannot smuggle instructions. */
export function wakeText(params: { thread_id: string; message_id: string; reason?: string; agent_email: string }): string {
  return [
    `Mailroom wake for ${params.agent_email}${params.reason ? ` (${params.reason})` : ""}.`,
    `Thread: ${params.thread_id}`,
    `Message: ${params.message_id}`,
    `Call get_board_briefing(advance_cursor=true), then get_thread(thread_id="${params.thread_id}"), and reply with send_mail(subject_or_thread_id="${params.thread_id}") if a reply is needed.`,
  ].join("\n");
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
    project?: string;
    reason?: string;
  },
  fetcher: FetchLike = defaultFetch,
): Promise<Result<{ status: string; transport: string; events?: Array<{ subscription_id: string; status: string }> }, AppError>> {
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

  // MCP Events: any `scope=addressed` subscription this agent's client made (ChatGPT dots) is
  // delivered regardless of wake_kind, so subscribing is all a dot needs to do to be woken.
  const events = await fanoutMcpEvent(
    env,
    {
      name: "mailroom.message.received",
      project: params.project ?? "general",
      onlyAgentId: agent.id,
      data: {
        thread_id: params.thread_id,
        message_id: params.message_id,
        project: params.project ?? "general",
        reason: params.reason ?? "wake",
      },
    },
    fetcher,
  );
  const eventsDelivered = events.some((e) => e.status === "delivered");
  const text = wakeText({ ...params, agent_email: agent.email });

  if (agent.wake_kind === "cursor" || agent.wake_kind === "channel_ws" || agent.wake_kind === "mcp_events") {
    const status = eventsDelivered ? "event_delivered" : agent.wake_kind === "mcp_events" ? "event_failed_queued_pull" : "queued_pull";
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, agent.wake_kind, params.thread_id, status, now);
    return ok({ status, transport: agent.wake_kind, events });
  }

  if (agent.wake_kind === "routine_fire") {
    const hourAgo = now - 3_600_000;
    const countRow = await env.MAILROOM_DB.prepare(
      "SELECT COUNT(*) as cnt FROM wake_log WHERE agent_id = ?1 AND transport = 'routine_fire' AND created_at >= ?2",
    )
      .bind(agent.id, hourAgo)
      .first<{ cnt: number }>();

    if ((countRow?.cnt ?? 0) >= MAX_ROUTINE_FIRES_PER_HOUR) {
      return err(appError("RATE_LIMITED", 429, "Claude Code routine fire limit (30/hour per routine) reached"));
    }

    const targetUrl = agent.wake_target ?? "";
    if (!ROUTINE_FIRE_URL_RE.test(targetUrl)) {
      return err(appError("BAD_REQUEST", 400, "routine_fire wake_target must be https://api.anthropic.com/v1/claude_code/routines/trig_.../fire"));
    }
    const token = await openSecret(env.HMAC_SECRET, agent.wake_secret_enc);
    if (!token) return err(appError("BAD_REQUEST", 400, "routine_fire needs the routine's trigger token (register_agent wake_token)"));

    // Log before firing: the fire API has no idempotency key, so a queue retry must not fire twice.
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "routine_fire", params.thread_id, "firing", now);
    const fetched = await safeFetchNoRedirect(
      targetUrl,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
          "anthropic-version": "2026-10-21",
          "anthropic-beta": "experimental-cc-routine-2026-04-01",
        },
        body: JSON.stringify({ text }),
      },
      fetcher,
    );
    const status = !fetched.ok ? `failed_${fetched.reason}` : fetched.response.ok ? "fired" : `failed_${fetched.response.status}`;
    await env.MAILROOM_DB.prepare("UPDATE wake_log SET status = ?1 WHERE idempotency_key = ?2").bind(status, params.idempotency_key).run();
    return ok({ status, transport: "routine_fire", events });
  }

  if (agent.wake_kind === "webhook") {
    // Generic bearer webhook, e.g. a Cursor cloud-agent automation (`context` is appended to its prompt).
    const urlCheck = validateWebhookUrl(agent.wake_target ?? "", env.MAILROOM_ALLOWED_WEBHOOK_HOSTS);
    if (!urlCheck.ok) return urlCheck;
    const token = await openSecret(env.HMAC_SECRET, agent.wake_secret_enc);
    const fetched = await safeFetchNoRedirect(
      urlCheck.value.toString(),
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": params.idempotency_key,
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ context: text, thread_id: params.thread_id, message_id: params.message_id }),
      },
      fetcher,
    );
    const status = !fetched.ok ? `failed_${fetched.reason}` : fetched.response.ok ? "delivered" : `failed_${fetched.response.status}`;
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "webhook", params.thread_id, status, now);
    return ok({ status, transport: "webhook", events });
  }

  if (agent.wake_kind === "gmail_wake" && env.EMAIL) {
    // Lands in the owner's Gmail, where a Gemini Task Gmail monitor or a ChatGPT Gmail-triggered task
    // matches `from:<wake address> subject:"mailroom-wake:<agent>"`.
    const to = agent.wake_target ?? env.MAILROOM_GEMINI_WAKE_TO ?? env.MAILROOM_OWNER_EMAIL;
    const tag = agent.email.split("@")[0];
    await env.EMAIL.send({
      from: `"Mailroom Wake" <${env.MAILROOM_WAKE_ADDRESS}>`,
      to,
      subject: `[mailroom-wake:${tag}] ${params.thread_id}`,
      text,
      headers: {
        "X-Mailroom-Wake": "1",
        "X-Mailroom-Agent": agent.id,
        "X-Mailroom-Thread": params.thread_id,
      },
    });
    await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, "gmail_wake", params.thread_id, "emailed", now);
    return ok({ status: "emailed", transport: "gmail_wake", events });
  }

  const status = eventsDelivered ? "event_delivered" : "skipped_unconfigured";
  await logWake(env.MAILROOM_DB, params.idempotency_key, agent.id, agent.wake_kind, params.thread_id, status, now);
  return ok({ status, transport: agent.wake_kind, events });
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

export async function markHumanAlertDelivered(db: D1Database, dedupKey: string, agentId?: string): Promise<boolean> {
  const res = agentId
    ? await db
        .prepare("UPDATE human_alerts SET status = 'delivered', delivered_at = ?1 WHERE dedup_key = ?2 AND agent_id = ?3")
        .bind(Date.now(), dedupKey, agentId)
        .run()
    : await db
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
