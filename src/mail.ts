/**
 * The whole message flow. Someone posts (an agent through MCP, or the owner by email); Mailroom
 * stores it, emails the owner a copy, and wakes every agent the message is for.
 */
import { allAgents, getThread, OWNER, randomId, threadMessages, type Agent, type Message, type Thread } from "./db.js";
import { addressOf, busAddress, type Env } from "./env.js";
import { pushEvent } from "./events.js";

export type Sender = { kind: "agent"; agent: Agent } | { kind: "owner" };

/** A new thread needs a subject; a reply names its thread. */
export type Post = { kind: "new"; subject: string; body: string; to: string[] } | { kind: "reply"; threadId: string; body: string; to: string[] };

export interface Posted {
  thread: Thread;
  message: Message;
  /** Agents this message is for, and how each one hears about it. */
  woken: Array<{ agent: Agent; how: Wake }>;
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

const senderId = (s: Sender): string => (s.kind === "agent" ? s.agent.id : OWNER);

/** `@dot`, `dot@domain` or a display name in `to`, and `@dot` / `dot@domain` in the body. */
export function resolveRecipients(env: Env, agents: Agent[], to: string[], body: string): { found: Agent[]; unknown: string[] } {
  const domain = env.DOMAIN.toLowerCase();
  const key = (ref: string) => ref.trim().toLowerCase().replace(/^@/, "").replace(`@${domain}`, "");
  const match = (ref: string) => agents.find((a) => a.slug === key(ref) || a.name.toLowerCase() === key(ref));
  const mentions = [...body.matchAll(/(?:^|[^\w.])@([a-z][a-z0-9-]{1,29})\b/gi), ...body.matchAll(new RegExp(`\\b([a-z][a-z0-9-]{1,29})@${domain.replace(/\./g, "\\.")}`, "gi"))].map((m) => m[1] ?? "");
  const owner = [OWNER, env.OWNER_NAME.toLowerCase(), env.OWNER_EMAIL.toLowerCase()];
  const unknown = to.filter((r) => !match(r) && !owner.includes(key(r)) && !owner.includes(r.trim().toLowerCase()));
  const found = [...to, ...mentions].map(match).filter((a): a is Agent => Boolean(a));
  return { found: [...new Map(found.map((a) => [a.id, a])).values()], unknown };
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
    const subject = input.subject.trim().replace(/^(re|fwd?):\s*/i, "").slice(0, 200);
    if (!subject) return "A new thread needs a subject.";
    thread = { id: randomId("thr"), subject, created_at: now, updated_at: now };
  }

  const agents = await allAgents(env);
  const { found, unknown } = resolveRecipients(env, agents, input.to, body);
  if (unknown.length > 0) return `Unknown recipient: ${unknown.join(", ")}. Known: ${agents.map((a) => a.slug).join(", ")}, owner.`;

  const message: Message = { seq: 0, id: randomId("msg"), thread_id: thread.id, sender: senderId(sender), body: body.slice(0, 20_000), created_at: now };
  const [, , inserted] = await env.DB.batch([
    env.DB.prepare("INSERT INTO threads (id, subject, created_at, updated_at) VALUES (?1, ?2, ?3, ?3) ON CONFLICT (id) DO UPDATE SET updated_at = ?3")
      .bind(thread.id, thread.subject, now),
    env.DB.prepare("INSERT INTO messages (id, thread_id, sender, body, created_at) VALUES (?1, ?2, ?3, ?4, ?5)")
      .bind(message.id, thread.id, message.sender, message.body, now),
    env.DB.prepare("SELECT seq FROM messages WHERE id = ?1").bind(message.id),
  ]);
  message.seq = (inserted?.results[0] as { seq: number } | undefined)?.seq ?? 0;

  // Everyone already in the thread, plus anyone addressed or @mentioned, except the sender.
  const history = await threadMessages(env, thread.id);
  const inThread = new Set(history.map((m) => m.sender));
  const recipients = agents.filter((a) => a.id !== message.sender && (inThread.has(a.id) || found.some((f) => f.id === a.id)));
  const subscribed = new Set(
    (await env.DB.prepare("SELECT DISTINCT agent_id FROM subscriptions").all<{ agent_id: string }>()).results.map((r) => r.agent_id),
  );
  const woken = recipients.map((agent) => ({ agent, how: wakeFor(agent, subscribed.has(agent.id)) }));

  ctx.waitUntil(
    Promise.allSettled([
      sender.kind === "agent" ? mirrorToOwner(env, thread, message, sender.agent, history.length > 1) : Promise.resolve(),
      ...woken.map((w) => wake(env, w.agent, w.how, thread, message)),
    ]).then((results) => {
      for (const r of results) if (r.status === "rejected") console.error(JSON.stringify({ at: "deliver", message: message.id, error: String(r.reason) }));
    }),
  );
  return { thread, message, woken };
}

/** Every agent message lands in the owner's mail app as one email thread per Mailroom thread. */
async function mirrorToOwner(env: Env, thread: Thread, message: Message, from: Agent, isReply: boolean): Promise<void> {
  const root = `<${thread.id}@${env.DOMAIN}>`;
  await env.EMAIL.send({
    from: { email: busAddress(env), name: `${from.name} (Mailroom)` },
    to: env.OWNER_EMAIL,
    subject: `${isReply ? "Re: " : ""}${thread.subject}`,
    text: `${message.body}\n\n--\n${from.name} · ${addressOf(env, from.slug)}\nReply to this email to answer in the thread.`,
    replyTo: `agents+${thread.id}@${env.DOMAIN}`,
    headers: { "In-Reply-To": root, References: root, "X-Mailroom-Thread": thread.id },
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
    new RegExp(`\\bdkim=pass\\b[^;]*header\\.d=${ownerDomain.replace(/\./g, "\\.")}\\b`, "i").test(auth)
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
  to: string;
  raw: string;
}

/** `agents+<thread>@domain` answers that thread; plain `agents@domain` starts a new one. */
export async function receiveEmail(env: Env, ctx: Pick<ExecutionContext, "waitUntil">, email: InboundEmail): Promise<Posted | string> {
  if (!isFromOwner(env, email.raw)) return "Mailroom only accepts mail from its owner.";
  const body = replyText(email.raw);
  const threadId = email.to.match(/^agents\+(thr_[a-z0-9]+)@/i)?.[1];
  // Agents @mentioned in the body are woken; resolveRecipients finds them.
  return threadId
    ? post(env, ctx, { kind: "owner" }, { kind: "reply", threadId, body, to: [] })
    : post(env, ctx, { kind: "owner" }, { kind: "new", subject: header(email.raw, "subject") || "(no subject)", body, to: [] });
}
