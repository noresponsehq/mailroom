import type { Env } from "../types.js";

export interface CloudflareEmailEvent {
  eventId: string;
  eventType: string;
  recipient?: string;
  reason?: string;
  timestamp?: string;
  [key: string]: unknown;
}

const SUPPRESSING_EVENTS = new Set([
  "cf.email.sending.bounced",
  "cf.email.sending.complained",
  "cf.email.sending.suppressed",
  "email.bounced",
  "email.complained",
]);

export async function ingestEmailServiceEvent(
  env: Env,
  event: CloudflareEmailEvent,
): Promise<{ deduplicated: boolean; suppressed: boolean }> {
  const now = Date.now();
  const ins = await env.MAILROOM_DB.prepare(
    `INSERT OR IGNORE INTO email_events (event_id, event_type, recipient, payload_json, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5)`,
  )
    .bind(event.eventId, event.eventType, event.recipient?.toLowerCase() ?? null, JSON.stringify(event), now)
    .run();

  if (!ins.meta.changes) {
    return { deduplicated: true, suppressed: false };
  }

  let suppressed = false;
  if (event.recipient && SUPPRESSING_EVENTS.has(event.eventType.toLowerCase())) {
    await env.MAILROOM_DB.prepare(
      `INSERT INTO suppressed_recipients (email, reason, event_id, suppressed_at)
       VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(email) DO UPDATE SET reason = excluded.reason, event_id = excluded.event_id, suppressed_at = excluded.suppressed_at`,
    )
      .bind(event.recipient.toLowerCase(), event.reason ?? event.eventType, event.eventId, now)
      .run();
    suppressed = true;
  }

  return { deduplicated: false, suppressed };
}

export async function isRecipientSuppressed(db: D1Database, email: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT email FROM suppressed_recipients WHERE email = ?1")
    .bind(email.toLowerCase())
    .first<{ email: string }>();
  return Boolean(row);
}
