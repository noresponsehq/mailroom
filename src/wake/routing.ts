import { OWNER_CONSOLE_AGENT_ID } from "../auth/identity.js";
import type { AgentRecord, Env } from "../types.js";

/**
 * Who should be woken by a new message:
 *  - explicit `wake_targets` (agent id, email, address local part, or display name)
 *  - agents whose own address the message was sent to (inbound mail to `<slug>@domain`)
 *  - agents that already posted in the thread (someone replied to their mail)
 *  - `@slug` / `slug@domain` mentions in the body
 * The sender is never woken by its own message, and the owner console never is.
 */

export interface WakeRecipient {
  agent_id: string;
  reasons: string[];
}

export async function resolveAgentRefs(env: Env, refs: string[]): Promise<{ found: AgentRecord[]; unknown: string[] }> {
  const clean = Array.from(new Set(refs.map((r) => String(r).trim()).filter(Boolean))).slice(0, 40);
  if (clean.length === 0) return { found: [], unknown: [] };
  const lowered = clean.map((r) => r.toLowerCase().replace(/^@/, ""));
  const rows =
    (
      await env.MAILROOM_DB.prepare(
        `SELECT * FROM agents WHERE id IN (SELECT value FROM json_each(?1))
           OR lower(email) IN (SELECT value FROM json_each(?2))
           OR lower(substr(email, 1, instr(email, '@') - 1)) IN (SELECT value FROM json_each(?2))
           OR lower(name) IN (SELECT value FROM json_each(?2))`,
      )
        .bind(JSON.stringify(clean), JSON.stringify(lowered))
        .all<AgentRecord>()
    ).results ?? [];
  const found: AgentRecord[] = [];
  const unknown: string[] = [];
  clean.forEach((ref, i) => {
    const l = lowered[i]!;
    const hit = rows.find(
      (a) => a.id === ref || a.email.toLowerCase() === l || a.email.toLowerCase().split("@")[0] === l || a.name.toLowerCase() === l,
    );
    if (hit) {
      if (!found.some((f) => f.id === hit.id)) found.push(hit);
    } else unknown.push(ref);
  });
  return { found, unknown };
}

export function escapeRegExp(v: string): string {
  return v.replace(/[\\^$.*+?()[\]{}|/-]/g, "\\$&");
}

export function extractMentions(env: Env, text: string): string[] {
  const out = new Set<string>();
  const domain = escapeRegExp(env.MAILROOM_DOMAIN.toLowerCase());
  for (const m of text.matchAll(new RegExp(`\\b([a-z][a-z0-9-]{1,30})@${domain}\\b`, "gi"))) out.add(m[1]!.toLowerCase());
  for (const m of text.matchAll(/(?:^|[\s(,])@([a-z][a-z0-9-]{1,30})\b/gi)) out.add(m[1]!.toLowerCase());
  return Array.from(out).slice(0, 20);
}

export async function computeWakeRecipients(
  env: Env,
  p: { threadId: string; senderAgentId: string | null; explicit?: string[]; directAgentIds?: string[]; bodyText?: string },
): Promise<{ recipients: WakeRecipient[]; unknown_targets: string[] }> {
  const map = new Map<string, Set<string>>();
  const add = (id: string, reason: string) => {
    if (!id || id === p.senderAgentId || id === OWNER_CONSOLE_AGENT_ID) return;
    if (!map.has(id)) map.set(id, new Set());
    map.get(id)!.add(reason);
  };

  const explicit = await resolveAgentRefs(env, p.explicit ?? []);
  explicit.found.forEach((a) => add(a.id, "wake_target"));
  (p.directAgentIds ?? []).forEach((id) => add(id, "addressed"));

  const participants =
    (
      await env.MAILROOM_DB.prepare(
        "SELECT DISTINCT sender_agent_id AS id FROM messages WHERE thread_id = ?1 AND sender_agent_id IS NOT NULL",
      )
        .bind(p.threadId)
        .all<{ id: string }>()
    ).results ?? [];
  participants.forEach((r) => add(r.id, "thread_reply"));

  if (p.bodyText) {
    const mentions = await resolveAgentRefs(env, extractMentions(env, p.bodyText));
    mentions.found.forEach((a) => add(a.id, "mention"));
  }

  // Only real agents (not legacy owner records) are woken.
  const ids = Array.from(map.keys());
  const valid = ids.length
    ? (
        (
          await env.MAILROOM_DB.prepare(
            `SELECT id FROM agents WHERE id IN (SELECT value FROM json_each(?1))
               AND COALESCE(identity_status, 'bound') NOT IN ('owner_console', 'legacy_owner')`,
          )
            .bind(JSON.stringify(ids))
            .all<{ id: string }>()
        ).results ?? []
      ).map((r) => r.id)
    : [];

  return {
    recipients: valid.map((id) => ({ agent_id: id, reasons: Array.from(map.get(id)!) })),
    unknown_targets: explicit.unknown,
  };
}

export async function enqueueWakes(
  env: Env,
  p: { messageId: string; threadId: string; recipients: WakeRecipient[]; claimEpoch?: number },
): Promise<void> {
  for (const r of p.recipients) {
    await env.MAILROOM_QUEUE.send({
      kind: "wake_agent",
      idempotency_key: `wake:${p.messageId}:${r.agent_id}`,
      message_id: p.messageId,
      thread_id: p.threadId,
      agent_id: r.agent_id,
      claim_epoch: p.claimEpoch ?? 0,
      reason: r.reasons.join(","),
    });
  }
}
