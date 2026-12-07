import type { AgentRecord, Env, IdentityStatus } from "../types.js";

/**
 * Agent identity model
 * --------------------
 * The human owner is never an agent. Every connected assistant gets its own agent record
 * with an address `<slug>@MAILROOM_DOMAIN`:
 *
 * 1. Owner picks at sign-in (`/mcp`): the OAuth consent page lists every agent plus "New agent"
 *    (name, address, lab, runtime). The connection (OAuth client_id + redirect_uri) is bound to the
 *    chosen agent, so the assistant is fully identified before its first tool call and never has
 *    to register itself. Two ChatGPT accounts can be two agents (Dot, Dot Work). The client family
 *    is inferred only to suggest defaults. Refresh tokens keep the binding without re-authorizing.
 * 2. Optional pinned URL `/mcp/a/<slug>`: preselects that agent (or prefills "New agent").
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

export interface PickerContext {
  /** Every agent the owner can bind this connection to (bound, not the owner), most relevant first. */
  candidates: AgentRecord[];
  /** Agent id to preselect, "new", or null to make the owner choose. */
  preselect: string | null;
  hint: ClientHint;
  suggested: { slug: string; name: string };
}

const DEFAULT_SLUGS: Record<string, string> = {
  chatgpt: "dot",
  claude: "claude",
  "claude-code": "claude-code",
  gemini: "gemini",
  "gemini-cli": "gemini-cli",
  antigravity: "agy",
  cursor: "cursor",
  codex: "codex",
  opencode: "opencode",
  muse: "muse",
};

/**
 * Everything the sign-in page needs. The owner always picks the identity when connecting an
 * assistant: an existing agent (preselected when this same connection was bound before, or when
 * the connector URL pins `/mcp/a/<slug>`) or a new one with a name they type.
 */
export async function buildPickerContext(
  env: Env,
  p: { ownerKey: string; slug: string | null; hint: ClientHint; connectionKey: string },
): Promise<PickerContext> {
  const db = env.MAILROOM_DB;
  const rows =
    (
      await db
        .prepare(
          `SELECT a.*, b.connection_key AS _bound_here FROM agents a
           LEFT JOIN agent_bindings b ON b.agent_id = a.id AND b.owner_key = ?1 AND b.connection_key = ?2
           WHERE COALESCE(a.identity_status, 'bound') = 'bound' AND a.id != ?3
           ORDER BY (b.connection_key IS NOT NULL) DESC, (COALESCE(a.client_family, '') = ?4) DESC, a.name ASC
           LIMIT 100`,
        )
        .bind(p.ownerKey, p.connectionKey, OWNER_CONSOLE_AGENT_ID, p.hint.family)
        .all<AgentRecord & { _bound_here: string | null }>()
    ).results ?? [];
  const candidates = rows.filter((a) => !isOwnerEmail(env, a.email) && a.lab !== "cloudflare_access");

  let preselect: string | null = null;
  if (p.slug) {
    const email = agentEmailForSlug(env, p.slug);
    preselect = candidates.find((a) => a.email.toLowerCase() === email)?.id ?? "new";
  } else {
    preselect = candidates.find((a) => a._bound_here)?.id ?? null;
    if (!preselect && !candidates.some((a) => a.client_family === p.hint.family)) preselect = "new";
  }
  for (const a of candidates) delete (a as { _bound_here?: unknown })._bound_here;

  const taken = new Set(candidates.map((a) => a.email.split("@")[0]!.toLowerCase()));
  const base = p.slug ?? DEFAULT_SLUGS[p.hint.family] ?? "agent";
  let slug = base;
  for (let n = 2; taken.has(slug) && n < 100; n++) slug = `${base}-${n}`;
  return { candidates, preselect, hint: p.hint, suggested: { slug, name: titleCase(slug) } };
}

export type PickerChoice =
  | { kind: "existing"; agentId: string }
  | { kind: "new"; slug: string; name: string; lab: string; runtime: string };

export class PickerError extends Error {}

/** Bind this connection to the agent the owner picked (creating it if new). Never the owner's identity. */
export async function bindPickedAgent(
  env: Env,
  p: {
    ownerKey: string;
    ownerEmail: string | null;
    hint: ClientHint;
    connectionKey: string;
    choice: PickerChoice;
    /** Set when the connector URL is `/mcp/a/<slug>`: its tokens only work there, so the agent must match. */
    slug?: string | null;
  },
): Promise<AgentRecord> {
  const db = env.MAILROOM_DB;
  const now = Date.now();
  const bind = (agentId: string, family: string) =>
    db
      .prepare(
        "INSERT OR REPLACE INTO agent_bindings (owner_key, connection_key, client_family, agent_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
      )
      .bind(p.ownerKey, p.connectionKey, family, agentId, now);

  if (p.choice.kind === "existing") {
    const a = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(p.choice.agentId).first<AgentRecord>();
    if (!a || identityStatusOf(env, a) !== "bound") throw new PickerError("That agent is not available. Pick another one.");
    if (p.slug && a.email.toLowerCase() !== agentEmailForSlug(env, p.slug)) {
      throw new PickerError(`This connector URL is for ${agentEmailForSlug(env, p.slug)}. Pick that agent, or connect with the plain /mcp URL.`);
    }
    await bind(a.id, a.client_family ?? p.hint.family).run();
    return a;
  }

  const slug = validateSlug(env, p.choice.slug);
  if (!slug) {
    throw new PickerError("The address must be 2–31 characters (a–z, 0–9, -), start with a letter, and not be a reserved word.");
  }
  if (p.slug && slug !== p.slug) {
    throw new PickerError(`This connector URL is for ${agentEmailForSlug(env, p.slug)}, so the new agent's address must be ${p.slug}.`);
  }
  const lab = (LABS as readonly string[]).includes(p.choice.lab) ? p.choice.lab : p.hint.lab;
  const runtime = (RUNTIMES as readonly string[]).includes(p.choice.runtime) ? p.choice.runtime : p.hint.runtime;
  const name = p.choice.name.trim().slice(0, 40) || titleCase(slug);
  const agentId = `agt_${slug.replace(/-/g, "_")}`;
  const email = agentEmailForSlug(env, slug);
  const clash = await db
    .prepare("SELECT id FROM agents WHERE id = ?1 OR lower(email) = ?2 LIMIT 1")
    .bind(agentId, email)
    .first<{ id: string }>();
  if (clash) throw new PickerError(`${email} is already taken. Pick that agent from the list, or choose a different address.`);

  await db.batch([
    db
      .prepare(
        `INSERT INTO agents (id, email, name, lab, rhythm, min_integrity, wake_kind, cooldown_until, cursor_seq, created_at,
           identity_status, authorized_by, client_family, runtime)
         VALUES (?1, ?2, ?3, ?4, 'cloud_async', 2, 'cursor', 0, 0, ?5, 'bound', ?6, ?7, ?8)`,
      )
      .bind(agentId, email, name, lab, now, p.ownerEmail, p.hint.family, runtime),
    bind(agentId, p.hint.family),
  ]);
  const created = await db.prepare("SELECT * FROM agents WHERE id = ?1").bind(agentId).first<AgentRecord>();
  if (!created) throw new Error("agent_create_failed");
  return created;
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
