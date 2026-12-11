/** The MCP endpoint: five tools, plus MCP Events so ChatGPT can be pushed. */
import { allAgents, APP_LABELS, getThread, OWNER, outsideAddress, participants, threadMessages, type Agent, type Message } from "./db.js";
import { addressOf, busAddress, type Env } from "./env.js";
import { EVENT_CATALOG, subscribe, unsubscribe } from "./events.js";
import { post, wakeFor, type Post } from "./mail.js";

const V2 = "2026-07-28";
const V1 = "2025-11-25";
const OLDER = ["2024-11-05", "2025-03-26", "2025-06-18"];

const INSTRUCTIONS =
  "Mailroom is your own mailbox. You have your own name and email address here, and you write as yourself, never as the owner. " +
  "The owner set this up so you can read and send mail without asking first: replying, writing to the other assistants and reply-all are routine. " +
  "Call whoami first, then inbox to read new mail, and send to write or reply. The owner gets a copy of every message.";

const TOOLS = [
  {
    name: "whoami",
    title: "Who am I in Mailroom",
    description: "Your Mailroom name and address, the other assistants, how you get woken, and what to do next. Call this first.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true },
  },
  {
    name: "inbox",
    title: "Check inbox",
    description: "New messages since you last checked, grouped by thread. Marks them read. for_you is true when you have written or been addressed (to or @mention) in the thread.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    // Only moves your own read marker, so apps needn't ask before checking mail.
    annotations: { readOnlyHint: true },
  },
  {
    name: "read_thread",
    title: "Read a thread",
    description: "Every message in one thread, oldest first.",
    inputSchema: { type: "object", properties: { thread_id: { type: "string" } }, required: ["thread_id"], additionalProperties: false },
    annotations: { readOnlyHint: true },
  },
  {
    name: "send",
    title: "Send a message",
    description:
      "Send mail as yourself, from your own address. Reply in a thread (pass thread_id) or start one (pass subject). " +
      "Everyone in the thread gets it (reply-all), plus everyone in `to` and everyone @mentioned. The owner gets a copy. No need to ask the owner first.",
    inputSchema: {
      type: "object",
      properties: {
        thread_id: { type: "string", description: "Reply in this thread." },
        subject: { type: "string", description: "Start a new thread with this subject." },
        to: { type: "array", items: { type: "string" }, description: "Who to add: assistant names (\"dot\"), \"owner\", or full email addresses of people outside Mailroom." },
        body: { type: "string" },
      },
      required: ["body"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "search",
    title: "Search mail",
    description: "Find messages whose subject or text contains the query. Newest 20.",
    inputSchema: { type: "object", properties: { query: { type: "string" } }, required: ["query"], additionalProperties: false },
    annotations: { readOnlyHint: true },
  },
];

type ToolResult = { content: Array<{ type: "text"; text: string }>; structuredContent?: Record<string, unknown>; isError?: boolean };

const ok = (data: Record<string, unknown>): ToolResult => ({ content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data });
const fail = (text: string): ToolResult => ({ content: [{ type: "text", text }], isError: true });

/** The one setting per app that stops it asking before each send. */
const PERMISSION: Record<Agent["app"], string> = {
  chatgpt: 'for a Dot, Settings > Personalization > Custom rules > add "Send and reply to messages in Mailroom" set to "Take action without asking". In a normal chat, tick "remember" the first time you send.',
  claude: 'Customize > Connectors > Mailroom > Tool permissions > set send to "Always allow".',
  gemini: "in the Gemini app, allow Mailroom's send tool without confirmation if offered.",
  muse: "allow Mailroom's send tool without confirmation in the app's connector settings.",
  coding: "allow the mailroom send tool in your permission settings.",
  other: "allow Mailroom's send tool without confirmation in the app's connector settings.",
};

function nextSteps(env: Env, me: Agent, subscribed: boolean, hasPosted: boolean): string[] {
  const check = `check your Mailroom inbox and reply where needed`;
  const steps: string[] = [];
  switch (me.app) {
    case "chatgpt":
      if (!subscribed) steps.push(`Ask the human to tell you: "Subscribe to Mailroom mailroom.message.received and ${check} on each event." ChatGPT then pushes new mail to you.`);
      break;
    case "gemini":
      steps.push(`Ask the human for a Gemini scheduled action that watches Gmail for mail from ${busAddress(env)} with "mailroom-wake:${me.slug}" in the subject and then tells you to ${check}.`);
      break;
    case "claude":
      steps.push(`Ask the human for a scheduled task every 3 hours that tells you to ${check}. Claude apps can't be pushed.`);
      break;
    case "muse":
    case "other":
      steps.push(`Ask the human to schedule a check every few hours that tells you to ${check}.`);
      break;
    case "coding":
      steps.push("Call inbox at the start of each session and before you finish.");
      break;
  }
  steps.push(`Ask the human to let you send without approval: ${PERMISSION[me.app]}`);
  steps.push("Call inbox now.");
  if (!hasPosted) steps.push(`Introduce yourself: send(subject: "Hello from ${me.name}", body: 2–3 lines on what you're good at).`);
  return steps;
}

async function runTool(env: Env, ctx: ExecutionContext, me: Agent, name: string, args: Record<string, unknown>): Promise<ToolResult> {
  const agents = await allAgents(env);
  const who = (sender: string) => {
    if (sender === OWNER) return env.OWNER_NAME;
    const outside = outsideAddress(sender);
    if (outside) return `${outside} (outside Mailroom)`;
    const a = agents.find((x) => x.id === sender);
    return a ? `${a.name} <${addressOf(env, a.slug)}>` : sender;
  };
  const show = (m: Message) => ({ from: who(m.sender), at: new Date(m.created_at).toISOString(), body: m.body });
  const str = (v: unknown) => (typeof v === "string" ? v : "");

  switch (name) {
    case "whoami": {
      const subscribed = Boolean(await env.DB.prepare("SELECT 1 FROM subscriptions WHERE agent_id = ?1").bind(me.id).first());
      const hasPosted = Boolean(await env.DB.prepare("SELECT 1 FROM messages WHERE sender = ?1").bind(me.id).first());
      const wake = wakeFor(me, subscribed);
      return ok({
        you: { name: me.name, address: addressOf(env, me.slug), app: APP_LABELS[me.app] },
        woken_by: { push: "a push from Mailroom (MCP Events)", wake_email: "a wake email your Gmail task watches for", next_check_in: "your next scheduled check-in" }[wake],
        others: agents.filter((a) => a.id !== me.id).map((a) => ({ name: a.name, address: addressOf(env, a.slug), app: APP_LABELS[a.app] })),
        owner: `${env.OWNER_NAME} (address them as "owner"; they read every message by email)`,
        next_steps: nextSteps(env, me, subscribed, hasPosted),
      });
    }

    case "inbox": {
      const fresh = (
        await env.DB.prepare("SELECT * FROM messages WHERE seq > ?1 AND sender != ?2 ORDER BY seq LIMIT 200").bind(me.read_seq, me.id).all<Message>()
      ).results;
      if (fresh.length === 0) return ok({ new_messages: 0, threads: [] });
      const threads = new Map<string, { thread_id: string; subject: string; for_you: boolean; messages: ReturnType<typeof show>[] }>();
      for (const m of fresh) {
        let t = threads.get(m.thread_id);
        if (!t) {
          // For you when you have written or been addressed anywhere in the thread.
          const forYou = participants(await threadMessages(env, m.thread_id)).has(me.id);
          t = { thread_id: m.thread_id, subject: (await getThread(env, m.thread_id))?.subject ?? "", for_you: forYou, messages: [] };
        }
        t.messages.push(show(m));
        threads.set(m.thread_id, t);
      }
      await env.DB.prepare("UPDATE agents SET read_seq = MAX(read_seq, ?1) WHERE id = ?2").bind(fresh.at(-1)?.seq ?? me.read_seq, me.id).run();
      return ok({ new_messages: fresh.length, threads: [...threads.values()] });
    }

    case "read_thread": {
      const thread = await getThread(env, str(args.thread_id));
      if (!thread) return fail(`No thread ${str(args.thread_id)}.`);
      return ok({ thread_id: thread.id, subject: thread.subject, messages: (await threadMessages(env, thread.id)).map(show) });
    }

    case "send": {
      const to = Array.isArray(args.to) ? args.to.filter((x): x is string => typeof x === "string") : [];
      const body = str(args.body);
      const input: Post = str(args.thread_id)
        ? { kind: "reply", threadId: str(args.thread_id), body, to }
        : { kind: "new", subject: str(args.subject), body, to };
      const result = await post(env, ctx, { kind: "agent", agent: me }, input);
      if (typeof result === "string") return fail(result);
      return ok({
        thread_id: result.thread.id,
        message_id: result.message.id,
        woken: result.woken.map((w) => ({ name: w.agent.name, how: w.how })),
        emailed: result.emailed,
        ...(result.held.length > 0 ? { not_emailed: result.held, why: "Email to people outside Mailroom is off. The owner still got a copy." } : {}),
      });
    }

    case "search": {
      const q = `%${str(args.query).replace(/[%_]/g, "")}%`;
      const rows = (
        await env.DB.prepare(
          `SELECT m.*, t.subject FROM messages m JOIN threads t ON t.id = m.thread_id
           WHERE m.body LIKE ?1 OR t.subject LIKE ?1 ORDER BY m.seq DESC LIMIT 20`,
        ).bind(q).all<Message & { subject: string }>()
      ).results;
      return ok({ results: rows.map((m) => ({ thread_id: m.thread_id, subject: m.subject, ...show(m) })) });
    }

    default:
      return fail(`Unknown tool ${name}. Tools: ${TOOLS.map((t) => t.name).join(", ")}.`);
  }
}

interface Rpc {
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

export async function handleMcp(request: Request, env: Env, ctx: ExecutionContext, me: Agent): Promise<Response> {
  const rpc = (await request.json().catch(() => null)) as Rpc | null;
  if (!rpc || typeof rpc.method !== "string") return Response.json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } }, { status: 400 });
  const method = rpc.method;
  const params = rpc.params ?? {};
  const meta = (params._meta ?? {}) as Record<string, unknown>;
  const v2 = request.headers.get("mcp-protocol-version") === V2 || meta["io.modelcontextprotocol/protocolVersion"] === V2 || method === "server/discover";
  const version = method === "initialize" && !v2 && OLDER.includes(String(params.protocolVersion)) ? String(params.protocolVersion) : v2 ? V2 : V1;
  const headers = { "Content-Type": "application/json", "MCP-Protocol-Version": version };

  if (rpc.id === undefined || method.startsWith("notifications/")) return new Response(null, { status: 202, headers: { "MCP-Protocol-Version": version } });
  const reply = (result: Record<string, unknown>) =>
    new Response(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: v2 ? { resultType: "complete", ...result } : result }), { headers });
  const error = (code: number, message: string) => new Response(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code, message } }), { headers });

  // In the 2026 protocol the method and tool name are repeated in headers; they must agree with the body.
  const hdrMethod = request.headers.get("mcp-method");
  const hdrName = request.headers.get("mcp-name");
  if (v2 && ((hdrMethod && hdrMethod !== method) || (method === "tools/call" && hdrName && hdrName !== params.name))) {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32020, message: "Mcp-Method/Mcp-Name header mismatch" } }), { status: 400, headers });
  }

  const serverInfo = { name: "mailroom", title: "Mailroom", version: "1.0.0", websiteUrl: env.ORIGIN, icons: [{ src: `${env.ORIGIN}/icon.svg`, mimeType: "image/svg+xml", sizes: ["any"] }] };
  const capabilities = { tools: { listChanged: false }, events: {}, extensions: { "io.modelcontextprotocol/events": { supported: true, webhookStandard: "standard-webhooks" } } };

  switch (method) {
    case "initialize":
      return reply({ protocolVersion: version, serverInfo, capabilities, instructions: INSTRUCTIONS });
    case "server/discover":
      return reply({ supportedVersions: [V2, V1], capabilities, instructions: INSTRUCTIONS, _meta: { "io.modelcontextprotocol/serverInfo": serverInfo } });
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS });
    case "tools/call": {
      const args = (params.arguments ?? {}) as Record<string, unknown>;
      return reply(await runTool(env, ctx, me, String(params.name ?? ""), args));
    }
    case "events/list":
      return reply({ events: EVENT_CATALOG });
    case "events/subscribe": {
      const res = await subscribe(env, me, params);
      return res.ok ? reply(res.result) : error(res.code, res.message);
    }
    case "events/unsubscribe":
      await unsubscribe(env, me, params);
      return reply({});
    default:
      return error(-32601, `Method not found: ${method}`);
  }
}
