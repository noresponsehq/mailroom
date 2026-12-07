import { hmacSignHex, hmacVerifyHex } from "../security/crypto.js";
import { defangTaintedText } from "../security/sanitizer.js";
import type { AttachmentRecord, Env, IntegrityLevel, ThreadRecord } from "../types.js";

const PREFIX_RE = /^(?:(?:re|fwd|fw|aw|sv|vs|antwort)(?:\[\d+\])?\s*:\s*)+/i;
const MAX_REFERENCES_BYTES = 1800;

export function normalizeCanonicalSubject(raw: string): string {
  const cleaned = raw.trim().replace(PREFIX_RE, "").replace(/\s+/g, " ").trim();
  return cleaned || "(no subject)";
}

export function formatAngleId(id: string): string {
  const trimmed = id.trim();
  if (trimmed.startsWith("<") && trimmed.endsWith(">")) return trimmed;
  return `<${trimmed.replace(/^<+|>+$/g, "")}>`;
}

export function pruneReferencesJWZ(
  syntheticRootId: string,
  historyIds: readonly string[],
  maxBytes = MAX_REFERENCES_BYTES,
): string {
  const root = formatAngleId(syntheticRootId);
  const cleaned: string[] = [];
  const seen = new Set<string>([root]);

  for (const raw of historyIds) {
    if (!raw) continue;
    const fmt = formatAngleId(raw);
    if (!seen.has(fmt)) {
      seen.add(fmt);
      cleaned.push(fmt);
    }
  }

  if (cleaned.length === 0) return root;

  const firstReal = cleaned[0]!;
  const tail = cleaned.slice(1);
  const full = [root, firstReal, ...tail].join(" ");
  if (full.length <= maxBytes) return full;

  const keptTail: string[] = [];
  let budget = maxBytes - root.length - 1 - firstReal.length;
  for (let i = tail.length - 1; i >= 0; i--) {
    const candidate = tail[i]!;
    if (candidate.length + 1 <= budget) {
      keptTail.unshift(candidate);
      budget -= candidate.length + 1;
    } else {
      break;
    }
  }
  return [root, firstReal, ...keptTail].join(" ");
}

export async function signDownloadUrl(
  env: Env,
  attachmentId: string,
  ttlSec = 3600,
): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + ttlSec;
  const sig = await hmacSignHex(env.HMAC_SECRET, `dl:${attachmentId}:${exp}`);
  return `${env.MAILROOM_MAIL_ORIGIN}/dl/${encodeURIComponent(attachmentId)}?exp=${exp}&sig=${sig}`;
}

export async function verifyDownloadSignature(
  env: Env,
  attachmentId: string,
  expStr: string | null,
  sig: string | null,
): Promise<boolean> {
  if (!expStr || !sig) return false;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  return hmacVerifyHex(env.HMAC_SECRET, `dl:${attachmentId}:${exp}`, sig);
}

export interface MirrorEnvelope {
  from: string;
  to: string;
  subject: string;
  text: string;
  headers: Record<string, string>;
}

export async function buildMirrorEnvelope(params: {
  env: Env;
  thread: ThreadRecord;
  senderName: string;
  senderPrincipal: string;
  integrity: IntegrityLevel;
  bodyText: string;
  statusTag?: string;
  attachments?: readonly AttachmentRecord[];
  approvalNonce?: string;
}): Promise<MirrorEnvelope> {
  const { env, thread, senderName, senderPrincipal, integrity, bodyText, statusTag, attachments = [], approvalNonce } = params;
  const domain = env.MAILROOM_DOMAIN;
  const [busLocal] = env.MAILROOM_BUS_ADDRESS.split("@");
  const localPart = busLocal || "agents";

  const refsHistory: string[] = JSON.parse(thread.references_json || "[]");
  const referencesHeader = pruneReferencesJWZ(thread.synthetic_root_id, refsHistory);
  const inReplyTo = thread.last_rfc_message_id
    ? formatAngleId(thread.last_rfc_message_id)
    : formatAngleId(thread.synthetic_root_id);

  const safeBody = defangTaintedText(bodyText, integrity);
  const lines: string[] = [];
  if (statusTag) {
    lines.push(`[${statusTag}]`);
    lines.push("");
  }
  lines.push(safeBody);

  const offloaded = attachments.filter((a) => a.size_bytes > 15 * 1024 * 1024);
  if (offloaded.length > 0) {
    lines.push("", "--- Large Artifacts (R2 Signed Links) ---");
    for (const att of offloaded) {
      const url = await signDownloadUrl(env, att.id, 86400);
      lines.push(`- ${att.filename} (${att.size_bytes} bytes): ${url}`);
    }
  }

  const replyAddress = approvalNonce
    ? `${localPart}+approve_${approvalNonce}@${domain}`
    : `${localPart}+t_${thread.id}@${domain}`;

  const subjectPrefix = refsHistory.length > 0 ? "Re: " : "";
  const safeSender = senderName.replace(/["\r\n]/g, "");

  const headers: Record<string, string> = {
    "Reply-To": `"Mailroom ${thread.project}" <${replyAddress}>`,
    "In-Reply-To": inReplyTo,
    References: referencesHeader,
    "List-Id": `"Mailroom ${thread.project}" <${thread.project}.${localPart}.${domain}>`,
    "List-Post": `<mailto:${localPart}+${thread.project}@${domain}>`,
    "Archived-At": `<${env.MAILROOM_MAIL_ORIGIN}/t/${thread.id}>`,
    "X-Mailroom-Agent": senderPrincipal,
    "X-Mailroom-Project": thread.project,
    "X-Mailroom-Integrity": String(integrity),
    "X-Mailroom-Status": statusTag ?? thread.status,
  };

  return {
    from: `"${safeSender} via Mailroom" <${env.MAILROOM_BUS_ADDRESS}>`,
    to: env.MAILROOM_OWNER_EMAIL,
    subject: `${subjectPrefix}${thread.canonical_subject}`,
    text: lines.join("\n"),
    headers,
  };
}
