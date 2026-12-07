import { randomId } from "../security/crypto.js";
import { parseRawHeaders, verifyHumanOverseerRaw } from "../security/auth-results.js";
import { defangTaintedText, stripHtmlToPlaintext } from "../security/sanitizer.js";
import { INTEGRITY, type Env, type IntegrityLevel, type ThreadRecord } from "../types.js";
import { formatAngleId, normalizeCanonicalSubject } from "./threading.js";
import { computeWakeRecipients, enqueueWakes, type WakeRecipient } from "../wake/routing.js";

const INLINE_PARSE_LIMIT_BYTES = 32 * 1024;
const D1_PREVIEW_LIMIT = 8000;

export interface InboundEmailInput {
  from: string;
  to: string;
  raw: ReadableStream<Uint8Array>;
  rawSize?: number;
}

export interface InboundEmailResult {
  action: "stored" | "sealed_rfc_vote" | "approved_proposal" | "yielded_task";
  thread_id?: string;
  woken?: WakeRecipient[];
  message_id?: string;
  integrity_floor: IntegrityLevel;
  r2_eml_key: string;
}

async function readHeadBytes(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(merged);
}

function splitHeaderAndBody(rawHead: string): { headerBlock: string; bodyText: string } {
  const idxCrLf = rawHead.indexOf("\r\n\r\n");
  const idxLf = rawHead.indexOf("\n\n");
  let splitIdx = -1;
  let sepLen = 2;
  if (idxCrLf !== -1 && (idxLf === -1 || idxCrLf < idxLf)) {
    splitIdx = idxCrLf;
    sepLen = 4;
  } else if (idxLf !== -1) {
    splitIdx = idxLf;
    sepLen = 2;
  }
  if (splitIdx === -1) {
    return { headerBlock: rawHead, bodyText: "" };
  }
  return {
    headerBlock: rawHead.slice(0, splitIdx),
    bodyText: rawHead.slice(splitIdx + sepLen),
  };
}

async function extractBodyText(contentType: string, rawBody: string): Promise<string> {
  const ctLower = contentType.toLowerCase();
  if (ctLower.startsWith("multipart/")) {
    const bMatch = contentType.match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
    const boundary = bMatch?.[1] ?? bMatch?.[2];
    if (boundary) {
      const parts = rawBody.split(`--${boundary}`).slice(1);
      let htmlFallback = "";
      for (const part of parts) {
        if (part.trim().startsWith("--")) break;
        const { headerBlock, bodyText } = splitHeaderAndBody(part.replace(/^\r?\n/, ""));
        const pHeaders = parseRawHeaders(headerBlock);
        const pCt = (pHeaders.find((h) => h.name === "content-type")?.value ?? "text/plain").toLowerCase();
        if (pCt.includes("text/plain")) {
          return bodyText.trim();
        }
        if (pCt.includes("text/html") && !htmlFallback) {
          htmlFallback = bodyText;
        }
      }
      if (htmlFallback) return stripHtmlToPlaintext(htmlFallback);
    }
  }
  if (ctLower.includes("text/html")) {
    return stripHtmlToPlaintext(rawBody);
  }
  return rawBody.trim();
}

function parseSubaddress(toAddress: string): { tagKind: "thread" | "rfc" | "approve" | "project" | "none"; value: string | null } {
  const local = toAddress.split("@")[0]?.toLowerCase() ?? "";
  const plus = local.indexOf("+");
  if (plus === -1) return { tagKind: "none", value: null };
  const tag = local.slice(plus + 1);
  if (tag.startsWith("t_")) return { tagKind: "thread", value: tag.slice(2) };
  if (tag.startsWith("rfc_")) return { tagKind: "rfc", value: tag.slice(4) };
  if (tag.startsWith("approve_")) return { tagKind: "approve", value: tag.slice(8) };
  return { tagKind: "project", value: tag || null };
}

export async function handleInboundEmail(
  env: Env,
  input: InboundEmailInput,
): Promise<InboundEmailResult> {
  const msgId = randomId("msg");
  const r2Key = `eml/inbound/${msgId}.eml`;

  const [r2Stream, parseStream] = input.raw.tee();
  const [headText] = await Promise.all([
    readHeadBytes(parseStream, INLINE_PARSE_LIMIT_BYTES),
    env.MAILROOM_BLOBS.put(r2Key, r2Stream, {
      httpMetadata: { contentType: "message/rfc822" },
    }),
  ]);

  const { headerBlock, bodyText: rawBody } = splitHeaderAndBody(headText);
  const headers = parseRawHeaders(headerBlock);
  const headerMap = new Map<string, string>();
  for (const h of headers) {
    if (!headerMap.has(h.name)) headerMap.set(h.name, h.value);
  }

  const overseer = verifyHumanOverseerRaw(headerBlock, env.MAILROOM_OWNER_EMAIL);
  const integrity: IntegrityLevel = overseer.verified
    ? INTEGRITY.HUMAN_VERIFIED
    : INTEGRITY.EXTERNAL_UNTRUSTED;

  const contentType = headerMap.get("content-type") ?? "text/plain";
  const plainBody = await extractBodyText(contentType, rawBody);
  const sanitizedPreview = defangTaintedText(plainBody, integrity).slice(0, D1_PREVIEW_LIMIT);

  const sub = parseSubaddress(input.to);
  const now = Date.now();

  const yieldHeader = headerMap.get("x-mailroom-yield");
  if (yieldHeader && overseer.verified) {
    const [taskId, epochStr] = yieldHeader.split(":").map((s) => s.trim());
    const epoch = Number(epochStr ?? "0");
    if (taskId && Number.isInteger(epoch)) {
      await env.MAILROOM_DB.batch([
        env.MAILROOM_DB.prepare(
          "UPDATE tasks SET status = 'yielded', handoff_json = ?1, heartbeat_expires_at = 0, updated_at = ?2 WHERE id = ?3 AND claim_epoch = ?4",
        ).bind(JSON.stringify({ next_step: sanitizedPreview.slice(0, 500) }), now, taskId, epoch),
        env.MAILROOM_DB.prepare("DELETE FROM resource_leases WHERE task_id = ?1 AND claim_epoch = ?2").bind(taskId, epoch),
      ]);
      return { action: "yielded_task", integrity_floor: integrity, r2_eml_key: r2Key };
    }
  }

  if (sub.tagKind === "approve" && sub.value && overseer.verified) {
    const proposal = await env.MAILROOM_DB.prepare(
      "SELECT id, message_id FROM action_proposals WHERE approval_nonce = ?1 AND status = 'quarantined'",
    )
      .bind(sub.value)
      .first<{ id: string; message_id: string }>();

    if (proposal) {
      await env.MAILROOM_DB.batch([
        env.MAILROOM_DB.prepare(
          "UPDATE action_proposals SET status = 'approved', approved_at = ?1 WHERE id = ?2",
        ).bind(now, proposal.id),
        env.MAILROOM_DB.prepare(
          "UPDATE messages SET integrity_floor = ?1 WHERE id = ?2",
        ).bind(INTEGRITY.HUMAN_VERIFIED, proposal.message_id),
      ]);
      return {
        action: "approved_proposal",
        message_id: proposal.message_id,
        integrity_floor: INTEGRITY.HUMAN_VERIFIED,
        r2_eml_key: r2Key,
      };
    }
  }

  if (sub.tagKind === "rfc" && sub.value) {
    const rfc = await env.MAILROOM_DB.prepare(
      "SELECT id, status FROM decision_rfcs WHERE id = ?1",
    )
      .bind(sub.value)
      .first<{ id: string; status: string }>();

    if (rfc && rfc.status === "open_blind") {
      const choiceMatch = sanitizedPreview.match(/choice\s*:\s*([a-zA-Z0-9_-]+)/i);
      const choice = choiceMatch?.[1] ?? sanitizedPreview.split(/\s+/)[0] ?? "abstain";
      const voteId = randomId("vote");
      const voterId = overseer.verified ? "human_overseer" : input.from.toLowerCase();
      const voterLab = overseer.verified ? "human" : "external";
      await env.MAILROOM_DB.prepare(
        `INSERT INTO decision_votes
         (id, rfc_id, agent_id, lab, lens, choice, rationale, blocking_evidence_receipt_id, sealed, created_at)
         VALUES (?1, ?2, ?3, ?4, 'email', ?5, ?6, NULL, 1, ?7)
         ON CONFLICT(rfc_id, agent_id) DO UPDATE SET choice = excluded.choice, rationale = excluded.rationale`,
      )
        .bind(voteId, rfc.id, voterId, voterLab, choice, sanitizedPreview, now)
        .run();

      return {
        action: "sealed_rfc_vote",
        integrity_floor: integrity,
        r2_eml_key: r2Key,
      };
    }
  }

  const rawSubject = headerMap.get("subject") ?? "(no subject)";
  const canonicalSubject = normalizeCanonicalSubject(rawSubject);
  const incomingMsgId = headerMap.get("message-id")
    ? formatAngleId(headerMap.get("message-id")!)
    : `<${msgId}@mail.${env.MAILROOM_DOMAIN}>`;
  const inReplyTo = headerMap.get("in-reply-to") ?? null;

  let thread: ThreadRecord | null = null;
  if (sub.tagKind === "thread" && sub.value) {
    thread = await env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE id = ?1")
      .bind(sub.value)
      .first<ThreadRecord>();
  }
  if (!thread && inReplyTo) {
    const cleanReply = formatAngleId(inReplyTo);
    thread = await env.MAILROOM_DB.prepare(
      "SELECT t.* FROM threads t JOIN messages m ON m.thread_id = t.id WHERE m.rfc_message_id = ?1 OR t.synthetic_root_id = ?1 LIMIT 1",
    )
      .bind(cleanReply)
      .first<ThreadRecord>();
  }

  const projectMatch = canonicalSubject.match(/^\[([a-z0-9_-]+)\]/i);
  const project =
    thread?.project ??
    (sub.tagKind === "project" && sub.value ? sub.value : null) ??
    projectMatch?.[1]?.toLowerCase() ??
    "general";

  let threadId: string;
  let refs: string[] = [];
  if (!thread) {
    threadId = randomId("thr");
    const syntheticRoot = `<${threadId}@mail.${env.MAILROOM_DOMAIN}>`;
    refs = [incomingMsgId];
    await env.MAILROOM_DB.prepare(
      `INSERT INTO threads (id, project, canonical_subject, synthetic_root_id, status, last_rfc_message_id, references_json, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?7)`,
    )
      .bind(threadId, project, canonicalSubject, syntheticRoot, incomingMsgId, JSON.stringify(refs), now)
      .run();
  } else {
    threadId = thread.id;
    refs = JSON.parse(thread.references_json || "[]");
    refs.push(incomingMsgId);
    await env.MAILROOM_DB.prepare(
      "UPDATE threads SET last_rfc_message_id = ?1, references_json = ?2, updated_at = ?3 WHERE id = ?4",
    )
      .bind(incomingMsgId, JSON.stringify(refs), now, threadId)
      .run();
  }

  const principal = overseer.verified ? env.MAILROOM_OWNER_EMAIL.toLowerCase() : input.from.toLowerCase();

  await env.MAILROOM_DB.batch([
    env.MAILROOM_DB.prepare(
      `INSERT INTO messages
       (id, thread_id, project, sender_agent_id, principal, integrity_floor, taint_sources_json, msg_type, rfc_message_id, in_reply_to, subject, body_preview, r2_eml_key, attachments_json, created_at)
       VALUES (?1, ?2, ?3, NULL, ?4, ?5, '[]', 'email', ?6, ?7, ?8, ?9, ?10, '[]', ?11)`,
    ).bind(
      msgId,
      threadId,
      project,
      principal,
      integrity,
      incomingMsgId,
      inReplyTo,
      canonicalSubject,
      sanitizedPreview,
      r2Key,
      now,
    ),
    env.MAILROOM_DB.prepare(
      "INSERT INTO messages_fts (message_id, project, principal, subject, body_preview) VALUES (?1, ?2, ?3, ?4, ?5)",
    ).bind(msgId, project, principal, canonicalSubject, sanitizedPreview),
  ]);

  if (!overseer.verified) {
    await env.MAILROOM_QUEUE.send({
      kind: "mirror_email",
      idempotency_key: `mirror:${msgId}`,
      message_id: msgId,
      thread_id: threadId,
    });
  }

  // Wake the agent the mail was addressed to (`<agent>@domain`) and every agent already in the thread.
  // Untrusted external mail is still enqueued, but dispatchAgentWake suppresses it below min_integrity.
  const baseLocal = (input.to.split("@")[0] ?? "").split("+")[0]!.toLowerCase();
  const directAgent = baseLocal
    ? await env.MAILROOM_DB.prepare("SELECT id FROM agents WHERE lower(email) = ?1")
        .bind(`${baseLocal}@${env.MAILROOM_DOMAIN}`.toLowerCase())
        .first<{ id: string }>()
    : null;
  const { recipients } = await computeWakeRecipients(env, {
    threadId,
    senderAgentId: null,
    directAgentIds: directAgent ? [directAgent.id] : [],
    bodyText: integrity >= INTEGRITY.INTERNAL_CLEAN ? sanitizedPreview : undefined,
  });
  await enqueueWakes(env, { messageId: msgId, threadId, recipients });

  return {
    action: "stored",
    thread_id: threadId,
    message_id: msgId,
    integrity_floor: integrity,
    r2_eml_key: r2Key,
    woken: recipients,
  };
}
