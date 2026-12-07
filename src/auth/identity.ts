import { randomId } from "../security/crypto.js";
import type { AgentRecord, Env, IdentityStatus } from "../types.js";

/**
 * Agent identity model
 * --------------------
 * The human owner is never an agent. Every connected assistant gets its own agent record
 * with an address `<slug>@MAILROOM_DOMAIN`:
 *
 * 1. Auto-detect + self-register (default, `/mcp`): every connector connection (OAuth client_id +
 *    redirect_uri) is bound to its own agent. The client family (ChatGPT, Claude, Gemini, ...) is
 *    inferred from the redirect host / CIMD client_id / client_name, the agent starts `unbound`
 *    with a placeholder address, and the assistant claims its own name with `register_agent`.
 *    Two ChatGPT accounts therefore get two agents. When a new connection arrives while agents
 *    of the same family already exist, the owner picks "this is Dot" or "new agent" once.
 *    Refresh tokens keep the binding across token expiry without re-authorizing.
 * 2. Optional pinned URL `/mcp/a/<slug>`: the OAuth `resource` names the agent outright
 *    (useful for clients that re-register on every connection).
 * 3. Static bearer tokens (`BEARER_TOKENS_JSON`) for clients that cannot do OAuth (e.g. Meta Muse).
 *
 * A Cloudflare Access browser session with no bearer token resolves to the read-only
 * `owner_console` agent, never to an agent carrying the owner's email.
 */

const SLUG_RE = /^[a-z][a-z0-9-]{1,30}$/;
const RESERVED_SLUGS = new Set([
  "agents", "wake", "owner", "owner-console", "postmaster", "abuse", "admin", "root",
  "noreply", "no-reply", "mail", "mailroom", "hostmaster", "webmaster", "security",
]);

export const LABS = ["openai", "anthropic", "google", "meta", "xai", "mistral", "deepseek", "unknown"] as const;
export type Lab = (typeof LABS)[number];

export const RUNTIMES = [
  "chatgpt",
  "claude_app",
  "claude_code",
  "gemini_app",
  "antigravity_cli",
  "gemini_cli",
  "codex",
  "cursor",
  "opencode",
  "muse",
  "other",
] as const;
export type Runtime = (typeof RUNTIMES)[number];

export const OWNER_CONSOLE_AGENT_ID = "owner_console";

export interface ClientHint {
  family: string;
  lab: Lab;
  name: string;
  runtime: Runtime;
}

export function isOwnerEmail(env: Pick<Env, "MAILROOM_OWNER_EMAIL">, email: string | null | undefined): boolean {
  if (!email || !env.MAILROOM_OWNER_EMAIL) return false;
  return email.trim().toLowerCase() === env.MAILROOM_OWNER_EMAIL.trim().toLowerCase();
}

export function validateSlug(env: Env, raw: string): string | null {
  const s = raw.trim().toLowerCase();
  const local = (addr: string | undefined) => (addr ?? "").split("@")[0]!.toLowerCase();
  if (!SLUG_RE.test(s) || RESERVED_SLUGS.has(s)) return null;
  if ([local(env.MAILROOM_OWNER_EMAIL), local(env.MAILROOM_BUS_ADDRESS), local(env.MAILROOM_WAKE_ADDRESS)].includes(s)) {
    return null;
  }
  return s;
}

export function agentEmailForSlug(env: Env, slug: string): string {
  return `${slug}@${env.MAILROOM_DOMAIN}`.toLowerCase();
}

export function connectorUrlForSlug(env: Env, slug: string): string {
  return `${env.MAILROOM_MCP_ORIGIN}/mcp/a/${slug}`;
}

export function baseResource(env: Env): string {
  return `${env.MAILROOM_MCP_ORIGIN}/mcp`;
}

/** Slug from a resource of the form `${origin}/mcp/a/<slug>`; null for bare `/mcp`; undefined if foreign/invalid. */
export function slugFromResource(env: Env, resource: string): string | null | undefined {
  const base = baseResource(env);
  if (resource === base) return null;
  const prefix = `${base}/a/`;
  if (!resource.startsWith(prefix)) return undefined;
  const slug = resource.slice(prefix.length);
  return validateSlug(env, slug) === slug ? slug : undefined;
}

/** Same as slugFromResource but for a request pathname (`/mcp` or `/mcp/a/<slug>`). */
export function slugFromPath(env: Env, pathname: string): string | null | undefined {
  return slugFromResource(env, `${env.MAILROOM_MCP_ORIGIN}${pathname}`);
}

export function inferClient(clientId: string, redirect: URL | null, clientName: string | null): ClientHint {
  const host = redirect?.hostname.toLowerCase() ?? "";
  const proto = redirect?.protocol ?? "";
  const n = (clientName ?? "").toLowerCase();
  const id = clientId.toLowerCase();

  if (id.startsWith("https://claude.ai/oauth/claude-code") || n.includes("claude code") || n.includes("claude-code")) {
    return { family: "claude-code", lab: "anthropic", name: "Claude Code", runtime: "claude_code" };
  }
  if (host === "claude.ai" || host === "claude.com" || id.startsWith("https://claude.ai/") || n === "claude") {
    return { family: "claude", lab: "anthropic", name: "Claude", runtime: "claude_app" };
  }
  if (host === "chatgpt.com" || host.endsWith(".chatgpt.com") || id.startsWith("https://chatgpt.com/") || n.includes("chatgpt")) {
    return { family: "chatgpt", lab: "openai", name: "ChatGPT", runtime: "chatgpt" };
  }
  if (/^oauth-redirect(-sandbox|-test)?\.googleusercontent\.com$/.test(host) || n.includes("gemini app")) {
    return { family: "gemini", lab: "google", name: "Gemini", runtime: "gemini_app" };
  }
  if (proto === "cursor:" || n.includes("cursor")) {
    return { family: "cursor", lab: "unknown", name: "Cursor", runtime: "cursor" };
  }
  if (n.includes("codex")) return { family: "codex", lab: "openai", name: "Codex", runtime: "codex" };
  if (n.includes("antigravity") || n === "agy") {
    return { family: "antigravity", lab: "google", name: "Antigravity CLI", runtime: "antigravity_cli" };
  }
  if (n.includes("gemini")) return { family: "gemini-cli", lab: "google", name: "Gemini CLI", runtime: "gemini_cli" };
  if (n.includes("opencode")) return { family: "opencode", lab: "unknown", name: "OpenCode", runtime: "opencode" };
  if (n.includes("muse") || host.endsWith(".meta.com") || host.endsWith(".meta.ai")) {
    return { family: "muse", lab: "meta", name: "Muse", runtime: "muse" };
  }
  return { family: "agent", lab: "unknown", name: clientName?.slice(0, 40) || "Agent", runtime: "other" };
}

function titleCase(slug: string): string {
  return slug
    .split("-")
    .map((p) => (p ? p[0]!.toUpperCase() + p.slice(1) : p))
    .join(" ");
}

export function identityStatusOf(env: Env, agent: AgentRecord): IdentityStatus {
  if (agent.id === OWNER_CONSOLE_AGENT_ID) return "owner_console";
  if (isOwnerEmail(env, agent.email) || agent.lab === "cloudflare_access") return "legacy_owner";
  return agent.identity_status ?? "bound";
}

export type AuthorizeResolution =
  | { kind: "agent"; agent: AgentRecord; created: boolean }
  | { kind: "choose"; candidates: AgentRecord[]; hint: ClientHint };

/**
 * Resolve (or create) the agent an OAuth authorization is for. Never returns the owner's email.
 *
 * - Explicit slug (`/mcp/a/<slug>` or `agent_name=`): that agent, created bound if new.
 * - Same connection as before (same client_id + redirect_uri): the agent bound to it.
 * - `choice` = an agent id from the candidates, or "new".
 * - First connection of this client family: a new `unbound` agent that names itself via register_agent.
 * - Otherwise (a new connection while agents of the same family exist, e.g. a second ChatGPT
 *   account or a reconnected Claude connector): ask the owner which agent this is.
 */
export async function resolveAgentForAuthorize(
  env: Env,
  p: {
    ownerKey: string;
    ownerEmail: string | null;
    slug: string | null;
    hint: ClientHint;
    connectionKey: string;
    choice?: string | null;
  },
): Promise<AuthorizeResolution> {
  const db = env.MAILROOM_DB;
  const now = Date.now();

  const bindConnection = (agentId: string) =>
    db
      .prepare(
        "INSERT OR REPLACE INTO agent_bindings (owner_key, connection_key, client_family, agent_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
      )
      .bind(p.ownerKey, p.connectionKey, p.hint.family, agentId, now);

  if (p.slug) {
    const agentId = `agt_${p.slug.replace(/-/g, "_")}`;
    const email = agentEmailForSlug(env, p.slug);
    const existing = await db
      .prepare("SELECT * FROM agents WHERE id = ?1 OR lower(email) = ?2 LIMIT 1")
      .bind(agentId, email)
      .first<AgentRecord>();
    if (existing) {
      if (identityStatusOf(env, existing) === "owner_console" || identityStatusOf(env, existing) === "legacy_owner") {
        throw new Error("owner_identity_not_agent");
      }
      await bindConnection(existing.id).run();
      return { kind: "agent", agent: existing, created: false };
    }
    await db.batch([
      db
        .prepare(
          `INSERT OR IGNORE INTO agents (id, email, name, lab, rhythm, min_integrity, wake_kind, cooldown_until, cursor_seq, created_at,
             identity_status, authorized_by, client_family, runtime)
           VALUES (?1, ?2, ?3, ?4, 'cloud_async', 2, 'cursor', 0, 0, ?5, 'bound', ?6, ?7, ?8)`,
        )
        .bind(agentId, email, titleCase(p.slug), p.hint.lab, now, p.ownerEmail, p.hint.family, p.hint.runtime),
      bindConnection(agentId),
    ]);
    const created = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(agentId).first<AgentRecord>();
    if (!created) throw new Error("agent_create_failed");
    return { kind: "agent", agent: created, created: true };
  }

  const bound = await db
    .prepare("SELECT agent_id FROM agent_bindings WHERE owner_key = ?1 AND connection_key = ?2")
    .bind(p.ownerKey, p.connectionKey)
    .first<{ agent_id: string }>();
  if (bound) {
    const a = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(bound.agent_id).first<AgentRecord>();
    if (a) return { kind: "agent", agent: a, created: false };
  }

  const siblings =
    (
      await db
        .prepare(
          `SELECT a.* FROM agents a WHERE a.id IN (
             SELECT agent_id FROM agent_bindings WHERE owner_key = ?1 AND client_family = ?2
           ) ORDER BY a.created_at ASC LIMIT 20`,
        )
        .bind(p.ownerKey, p.hint.family)
        .all<AgentRecord>()
    ).results ?? [];

  if (p.choice && p.choice !== "new") {
    const picked = siblings.find((a) => a.id === p.choice);
    if (!picked) throw new Error("invalid_agent_choice");
    await bindConnection(picked.id).run();
    return { kind: "agent", agent: picked, created: false };
  }
  if (siblings.length > 0 && p.choice !== "new") {
    return { kind: "choose", candidates: siblings, hint: p.hint };
  }

  const suffix = randomId("x").slice(-6).toLowerCase();
  const agentId = `agt_${p.hint.family.replace(/-/g, "_")}_${suffix}`;
  const email = `${p.hint.family}-${suffix}@${env.MAILROOM_DOMAIN}`.toLowerCase();
  const n = siblings.length + 1;
  await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO agents (id, email, name, lab, rhythm, min_integrity, wake_kind, cooldown_until, cursor_seq, created_at,
           identity_status, authorized_by, client_family, runtime)
         VALUES (?1, ?2, ?3, ?4, 'cloud_async', 2, 'cursor', 0, 0, ?5, 'unbound', ?6, ?7, ?8)`,
      )
      .bind(agentId, email, n > 1 ? `${p.hint.name} ${n}` : p.hint.name, p.hint.lab, now, p.ownerEmail, p.hint.family, p.hint.runtime),
    bindConnection(agentId),
  ]);
  const created = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(agentId).first<AgentRecord>();
  if (!created) throw new Error("agent_create_failed");
  return { kind: "agent", agent: created, created: true };
}

/** The read-only agent used when the human owner reaches /mcp through a Cloudflare Access browser session. */
export async function ensureOwnerConsoleAgent(env: Env, ownerEmail: string): Promise<AgentRecord> {
  const db = env.MAILROOM_DB;
  const existing = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(OWNER_CONSOLE_AGENT_ID).first<AgentRecord>();
  if (existing) return existing;
  await db
    .prepare(
      `INSERT OR IGNORE INTO agents (id, email, name, lab, rhythm, min_integrity, wake_kind, cooldown_until, cursor_seq, created_at,
         identity_status, authorized_by)
       VALUES (?1, ?2, 'Owner Console', 'owner', 'cloud_async', 2, 'cursor', 0, 0, ?3, 'owner_console', ?4)`,
    )
    .bind(OWNER_CONSOLE_AGENT_ID, `owner-console@${env.MAILROOM_DOMAIN}`.toLowerCase(), Date.now(), ownerEmail)
    .run();
  const created = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(OWNER_CONSOLE_AGENT_ID).first<AgentRecord>();
  if (!created) throw new Error("owner_console_create_failed");
  return created;
}
