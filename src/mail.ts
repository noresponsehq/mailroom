/**
 * The whole message flow. Someone posts (an agent through MCP, the owner or an outside person by
 * email); Mailroom stores it, emails the owner a copy, emails outside people in the thread, and
 * wakes every agent the message is for.
 */
import {
  allAgents, getThread, OWNER, outsideParticipants, outsideSender, participants, randomId, threadMessages,
  type Agent, type Message, type Thread,
} from "./db.js";
import { addressOf, busAddress, threadAddress, type Env } from "./env.js";
import { pushEvent } from "./events.js";

export type Sender = { kind: "agent"; agent: Agent } | { kind: "owner" } | { kind: "outside"; address: string; name: string };

/** A new thread needs a subject; a reply names its thread. */
export type Post = { kind: "new"; subject: string; body: string; to: string[] } | { kind: "reply"; threadId: string; body: string; to: string[] };

export interface Posted {
  thread: Thread;
  message: Message;
  /** Agents this message is for, and how each one hears about it. */
  woken: Array<{ agent: Agent; how: Wake }>;
  /** Outside people this message is emailed to. */
  emailed: string[];
  /** Outside people in the thread who were not emailed because outbound mail is off. */
  held: string[];
}

/**
 * How an agent hears about new mail. ChatGPT gets a push (MCP Events), Gemini gets a wake email its
 * Gmail task watches for, and every other app checks its inbox on a schedule.
 */
export type Wake = "push" | "wake_email" | "next_check_in";

export function wakeFor(agent: Agent, hasSubscription: boolean): Wake {
  switch (agent.app) {
    case "gemini":
      return "wake_email";
    case "chatgpt":
    case "claude":
    case "muse":
    case "coding":
    case "other":
      return hasSubscription ? "push" : "next_check_in";
  }
}

function senderId(s: Sender): string {
  switch (s.kind) {
    case "agent":
      return s.agent.id;
    case "owner":
      return OWNER;
    case "outside":
      return outsideSender(s.address);
  }
}

/** Escapes every regular-expression metacharacter, so a domain matches only itself. */
const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const EMAIL = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

export interface Recipients {
  agents: Agent[];
  /** Outside email addresses named in `to`. */
  outside: string[];
  unknown: string[];
}

/** `dot`, `@dot`, `dot@domain` or a display name in `to`, plus `@dot` / `dot@domain` in the body. Other emails are outside people. */
export function resolveRecipients(env: Env, agents: Agent[], to: string[], body: string): Recipients {
  const domain = env.DOMAIN.toLowerCase();
  const key = (ref: string) => ref.trim().toLowerCase().replace(/^@/, "").replace(`@${domain}`, "");
  const match = (ref: string) => agents.find((a) => a.slug === key(ref) || a.name.toLowerCase() === key(ref));
  const mentions = [
    ...body.matchAll(/(?:^|[^\w.])@([a-z][a-z0-9-]{1,29})\b/gi),
    ...body.matchAll(new RegExp(`\\b([a-z][a-z0-9-]{1,29})@${escapeRegExp(domain)}`, "gi")),
  ].map((m) => m[1] ?? "");
  const owner = [OWNER, env.OWNER_NAME.toLowerCase(), env.OWNER_EMAIL.toLowerCase()];
  const isOwner = (r: string) => owner.includes(key(r)) || owner.includes(r.trim().toLowerCase());
  const isOutside = (r: string) => EMAIL.test(r.trim()) && !r.trim().toLowerCase().endsWith(`@${domain}`);
  const unknown = to.filter((r) => !match(r) && !isOwner(r) && !isOutside(r));
  const outside = [...new Set(to.filter((r) => !match(r) && !isOwner(r) && isOutside(r)).map((r) => r.trim().toLowerCase()))];
  const found = [...to, ...mentions].map(match).filter((a): a is Agent => Boolean(a));
  return { agents: [...new Map(found.map((a) => [a.id, a])).values()], outside, unknown };
}

export async function post(env: Env, ctx: Pick<ExecutionContext, "waitUntil">, sender: Sender, input: Post): Promise<Posted | string> {
  const body = input.body.trim();
  if (!body) return "The message is empty.";
  const now = Date.now();

  let thread: Thread;
  if (input.kind === "reply") {
    const found = await getThread(env, input.threadId);
    if (!found) return `No thread ${input.threadId}. Use inbox to see thread ids, or send with a subject to start one.`;
    thread = { ...found, updated_at: now };
  } else {
    const subject = input.subject.trim().replace(/^((re|fwd?):\s*)+/i, "").slice(0, 200);
    if (!subject) return "A new thread needs a subject.";
    thread = { id: randomId("thr"), subject, created_at: now, updated_at: now };
  }

  const agents = await allAgents(env);
  const named = resolveRecipients(env, agents, input.to, body);
  if (named.unknown.length > 0) {
    return `Unknown recipient: ${named.unknown.join(", ")}. Use an agent (${agents.map((a) => a.slug).join(", ")}), "owner", or a full email address.`;
  }
  // Only agents write to outside people; the owner writes from their own mailbox.
  const newOutside = sender.kind === "agent" ? named.outside : [];

  const message: Message = {
    seq: 0, id: randomId("msg"), thread_id: thread.id, sender: senderId(sender),
    named: [...named.agents.map((a) => a.id), ...newOutside].join(" "), body: body.slice(0, 20_000), created_at: now,
  };
  const [, , inserted] = await env.DB.batch([
    env.DB.prepare("INSERT INTO threads (id, subject, created_at, updated_at) VALUES (?1, ?2, ?3, ?3) ON CONFLICT (id) DO UPDATE SET updated_at = ?3")
      .bind(thread.id, thread.subject, now),
    env.DB.prepare("INSERT INTO messages (id, thread_id, sender, named, body, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
      .bind(message.id, thread.id, message.sender, message.named, message.body, now),
    env.DB.prepare("SELECT seq FROM messages WHERE id = ?1").bind(message.id),
  ]);
  message.seq = (inserted?.results[0] as { seq: number } | undefined)?.seq ?? 0;

  // Everyone who has written or been addressed in the thread (this message included), except the sender.
  const history = await threadMessages(env, thread.id);
  const inThread = participants(history);
  const recipients = agents.filter((a) => a.id !== message.sender && inThread.has(a.id));
  const subscribed = new Set(
    (await env.DB.prepare("SELECT DISTINCT agent_id FROM subscriptions").all<{ agent_id: string }>()).results.map((r) => r.agent_id),
  );
  const woken = recipients.map((agent) => ({ agent, how: wakeFor(agent, subscribed.has(agent.id)) }));

  // Agents reply-all: every outside person in the thread gets an agent's message.
  const outsiders = sender.kind === "agent" ? outsideParticipants(history) : [];
  const emailed = env.OUTBOUND === "on" ? outsiders : [];
  const held = env.OUTBOUND === "on" ? [] : outsiders;
  const isReply = history.length > 1;

  ctx.waitUntil(
    Promise.allSettled([
      sender.kind === "owner" ? Promise.resolve() : copyToOwner(env, thread, message, sender, isReply),
      ...(sender.kind === "agent" ? emailed.map((to) => emailOutside(env, thread, message, sender.agent, to, isReply)) : []),
      ...woken.map((w) => wake(env, w.agent, w.how, thread, message)),
    ]).then((results) => {
      for (const r of results) if (r.status === "rejected") console.error(JSON.stringify({ at: "deliver", message: message.id, error: String(r.reason) }));
    }),
  );
  return { thread, message, woken, emailed, held };
}

const threadHeaders = (env: Env, thread: Thread): Record<string, string> => {
  const root = `<${thread.id}@${env.DOMAIN}>`;
  return { "In-Reply-To": root, References: root, "X-Mailroom-Thread": thread.id };
};

/** Every message not written by the owner lands in the owner's mailbox, one email thread per Mailroom thread. */
async function copyToOwner(env: Env, thread: Thread, message: Message, sender: Exclude<Sender, { kind: "owner" }>, isReply: boolean): Promise<void> {
  const from =
    sender.kind === "agent"
      ? { email: addressOf(env, sender.agent.slug), name: sender.agent.name }
      : { email: busAddress(env), name: `${sender.name || sender.address} (outside, via Mailroom)` };
  const signature = sender.kind === "agent" ? `${sender.agent.name} · ${addressOf(env, sender.agent.slug)}` : `From outside: ${sender.address}`;
  const outside = message.named.split(" ").filter((n) => n.includes("@"));
  const cc = outside.length > 0 ? `\nAlso sent to: ${outside.join(", ")}` : "";
  await env.EMAIL.send({
    from,
    to: env.OWNER_EMAIL,
    subject: `${isReply ? "Re: " : ""}${thread.subject}`,
    text: `${message.body}\n\n--\n${signature}${cc}\nReply to this email to answer in the thread.`,
    replyTo: threadAddress(env, thread.id),
    headers: threadHeaders(env, thread),
  });
}

/** An agent's message to someone outside, from the agent's own address. Replies come back into the thread. */
async function emailOutside(env: Env, thread: Thread, message: Message, agent: Agent, to: string, isReply: boolean): Promise<void> {
  await env.EMAIL.send({
    from: { email: addressOf(env, agent.slug), name: agent.name },
    to,
    subject: `${isReply ? "Re: " : ""}${thread.subject}`,
    text: `${message.body}\n\n--\n${agent.name}`,
    replyTo: threadAddress(env, thread.id, agent.slug),
    headers: threadHeaders(env, thread),
  });
}

async function wake(env: Env, agent: Agent, how: Wake, thread: Thread, message: Message): Promise<void> {
  switch (how) {
    case "push":
      await pushEvent(env, agent.id, { thread_id: thread.id, message_id: message.id, seq: message.seq });
      return;
    case "wake_email":
      // Ids only, never message content: a wake can't carry instructions.
      await env.EMAIL.send({
        from: { email: busAddress(env), name: "Mailroom" },
        to: env.OWNER_EMAIL,
        subject: `[mailroom-wake:${agent.slug}] ${thread.id}`,
        text: `New Mailroom mail for ${agent.name}. Call inbox in Mailroom, then reply with send (thread ${thread.id}).`,
        headers: { "X-Mailroom-Wake": agent.slug },
      });
      return;
    case "next_check_in":
      return;
  }
}

/* ---------- Owner replies by email ---------- */

/** The owner's mail, verified by Cloudflare's own Authentication-Results (always the topmost one). */
export function isFromOwner(env: Env, rawHeaders: string): boolean {
  const headers = unfold(rawHeaders);
  const from = headers.filter((h) => h.name === "from");
  const address = from[0]?.value.match(/<([^>]+)>/)?.[1] ?? from[0]?.value.trim();
  if (from.length !== 1 || address?.toLowerCase() !== env.OWNER_EMAIL.toLowerCase()) return false;
  const auth = headers.find((h) => h.name === "authentication-results")?.value ?? "";
  const ownerDomain = env.OWNER_EMAIL.split("@")[1]?.toLowerCase() ?? "";
  return (
    /^mx\.cloudflare\.net\b/i.test(auth) &&
    /\bdmarc=pass\b/i.test(auth) &&
    new RegExp(`\\bdkim=pass\\b[^;]*header\\.d=${escapeRegExp(ownerDomain)}\\b`, "i").test(auth)
  );
}

function unfold(raw: string): Array<{ name: string; value: string }> {
  const out: Array<{ name: string; value: string }> = [];
  for (const line of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (line === "") break;
    const last = out.at(-1);
    if (/^[ \t]/.test(line) && last) last.value += ` ${line.trim()}`;
    else if (line.includes(":")) out.push({ name: line.slice(0, line.indexOf(":")).trim().toLowerCase(), value: line.slice(line.indexOf(":") + 1).trim() });
  }
  return out;
}

const header = (raw: string, name: string): string => unfold(raw).find((h) => h.name === name)?.value ?? "";

function decodeBody(part: string): string {
  const split = part.search(/\r?\n\r?\n/);
  const head = split === -1 ? part : part.slice(0, split);
  const body = split === -1 ? "" : part.slice(split).replace(/^\r?\n\r?\n/, "");
  const encoding = header(head, "content-transfer-encoding").toLowerCase();
  const bytes =
    encoding === "base64"
      ? Uint8Array.from(atob(body.replace(/\s+/g, "")), (c) => c.charCodeAt(0))
      : encoding === "quoted-printable"
        ? Uint8Array.from(body.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))), (c) => c.charCodeAt(0))
        : new TextEncoder().encode(body);
  return new TextDecoder().decode(bytes);
}

/** The plain-text part of an email, without the quoted message it replies to. */
export function replyText(raw: string): string {
  const split = raw.search(/\r?\n\r?\n/);
  const head = raw.slice(0, split === -1 ? raw.length : split);
  const boundary = header(head, "content-type").match(/boundary="?([^";]+)"?/i)?.[1];
  const parts = boundary ? raw.split(`--${boundary}`).slice(1) : [raw];
  const plain = parts.find((p) => /content-type:\s*text\/plain/i.test(p.slice(0, p.search(/\r?\n\r?\n/) + 1))) ?? (boundary ? "" : raw);
  const text = decodeBody(plain).replace(/\r\n/g, "\n");
  const quoteStart = text.search(/^>/m);
  const unquoted = quoteStart === -1 ? text : text.slice(0, quoteStart);
  return unquoted.replace(/\n?On [^\n]*(\n[^\n]*)?wrote:\s*$/, "").trim();
}

export interface InboundEmail {
  /** The envelope recipient Cloudflare delivered to. */
  to: string;
  /** The envelope sender. */
  from: string;
  raw: string;
}

/** The sender's address and display name from the From header. */
function fromHeader(raw: string): { address: string; name: string } {
  const value = header(raw, "from");
  const address = (value.match(/<([^>]+)>/)?.[1] ?? value).trim().toLowerCase();
  // A display name only; it is never rendered as HTML, but angle brackets and quotes have no place in it.
  const name = value.replace(/<[^>]*>/g, "").replace(/[<>"]/g, "").trim();
  return { address, name: name === address ? "" : name };
}

/**
 * Mail to the domain. `<anyone>+<thread>@domain` answers that thread; `<agent>@domain` starts a
 * thread with that agent; `agents@domain` starts one with nobody named. The owner is recognised by
 * Cloudflare's authentication results; anyone else is an outside person.
 */
export async function receiveEmail(env: Env, ctx: Pick<ExecutionContext, "waitUntil">, email: InboundEmail): Promise<Posted | string> {
  const domain = env.DOMAIN.toLowerCase();
  const local = email.to.toLowerCase().match(new RegExp(`^([a-z0-9-]+)(?:\\+(thr_[a-z0-9]+))?@${escapeRegExp(domain)}$`));
  if (!local) return `Mailroom has no mailbox ${email.to}.`;
  const [, box = "", threadId] = local;

  const autoSubmitted = header(email.raw, "auto-submitted").toLowerCase();
  if ((autoSubmitted && autoSubmitted !== "no") || /^(bulk|list|junk)$/i.test(header(email.raw, "precedence"))) return "Mailroom does not accept automatic mail.";

  const from = fromHeader(email.raw);
  const owner = isFromOwner(env, email.raw);
  if (!owner && from.address === env.OWNER_EMAIL.toLowerCase()) return "This mail claims to be from the owner but failed authentication.";
  if (!owner && (from.address.endsWith(`@${domain}`) || !EMAIL.test(from.address))) return "Mailroom does not accept mail from this sender.";
  const sender: Sender = owner ? { kind: "owner" } : { kind: "outside", address: from.address, name: from.name };

  const body = replyText(email.raw);
  if (threadId) return post(env, ctx, sender, { kind: "reply", threadId, body, to: [] });
  const subject = header(email.raw, "subject") || "(no subject)";
  if (box === "agents") return post(env, ctx, sender, { kind: "new", subject, body, to: [] });
  const agent = (await allAgents(env)).find((a) => a.slug === box);
  if (!agent) return `Mailroom has no mailbox ${email.to}.`;
  return post(env, ctx, sender, { kind: "new", subject, body, to: [agent.slug] });
}
