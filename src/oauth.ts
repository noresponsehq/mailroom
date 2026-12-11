/**
 * OAuth 2.1 for assistants. The one idea: the owner signs in (Cloudflare Access) and picks which
 * agent the connecting assistant is. Every token after that belongs to that agent, never to the owner.
 */
import { allAgents, getAgent, isApp, randomId, sha256Hex, type Agent, type App } from "./db.js";
import type { Env } from "./env.js";
import { bytesToBase64Url, verifyJwt } from "./jwt.js";
import { renderSignin } from "./signin.js";

const ACCESS_TTL_MS = 3600_000;
const REFRESH_TTL_MS = 30 * 86400_000;
const CODE_TTL_MS = 5 * 60_000;
const PAGE_TTL_MS = 10 * 60_000;
const SCOPES = ["mailroom:read", "mailroom:write"];
const OAUTH_PARAMS = ["client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "resource", "scope"] as const;

interface Client {
  client_id: string;
  name: string;
  redirect_uris_json: string;
  jwks_uri: string | null;
}

export const resourceUrl = (env: Env): string => `${env.ORIGIN}/mcp`;

export function protectedResourceMetadata(env: Env) {
  return { resource: resourceUrl(env), authorization_servers: [env.ORIGIN], bearer_methods_supported: ["header"], scopes_supported: SCOPES };
}

export function authorizationServerMetadata(env: Env) {
  return {
    issuer: env.ORIGIN,
    authorization_endpoint: `${env.ORIGIN}/oauth/authorize`,
    token_endpoint: `${env.ORIGIN}/oauth/token`,
    registration_endpoint: `${env.ORIGIN}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
    scopes_supported: SCOPES,
  };
}

export function unauthorized(env: Env): Response {
  return Response.json(
    { error: "unauthorized" },
    { status: 401, headers: { "WWW-Authenticate": `Bearer resource_metadata="${env.ORIGIN}/.well-known/oauth-protected-resource"` } },
  );
}

const oauthError = (error: string, description: string, status = 400): Response =>
  Response.json({ error, error_description: description }, { status, headers: { "Cache-Control": "no-store" } });

/** Dynamic client registration (RFC 7591), used by Claude, Muse and most MCP clients. */
export async function register(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => null)) as {
    client_name?: unknown;
    redirect_uris?: unknown;
    token_endpoint_auth_method?: unknown;
    jwks_uri?: unknown;
  } | null;
  const uris = Array.isArray(body?.redirect_uris) ? body.redirect_uris.filter((u): u is string => typeof u === "string") : [];
  if (uris.length === 0) return oauthError("invalid_redirect_uri", "redirect_uris is required");
  const jwksUri = body?.token_endpoint_auth_method === "private_key_jwt" && typeof body.jwks_uri === "string" ? body.jwks_uri : null;
  const client: Client = {
    client_id: randomId("cli"),
    name: typeof body?.client_name === "string" ? body.client_name.slice(0, 60) : "Assistant",
    redirect_uris_json: JSON.stringify(uris),
    jwks_uri: jwksUri,
  };
  await saveClient(env, client);
  return Response.json(
    {
      client_id: client.client_id,
      client_name: client.name,
      redirect_uris: uris,
      token_endpoint_auth_method: jwksUri ? "private_key_jwt" : "none",
      ...(jwksUri ? { jwks_uri: jwksUri } : {}),
    },
    { status: 201 },
  );
}

async function saveClient(env: Env, c: Client): Promise<void> {
  await env.DB.prepare(
    "INSERT OR REPLACE INTO oauth_clients (client_id, name, redirect_uris_json, jwks_uri, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
  )
    .bind(c.client_id, c.name, c.redirect_uris_json, c.jwks_uri, Date.now())
    .run();
}

/** Known client, or a client id that is an https URL to its own metadata document (how ChatGPT connects). */
async function findClient(env: Env, clientId: string): Promise<Client | null> {
  const known = await env.DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?1").bind(clientId).first<Client>();
  if (known || !clientId.startsWith("https://")) return known;
  const res = await fetch(clientId, { redirect: "error", headers: { Accept: "application/json" } }).catch(() => null);
  const doc = res?.ok
    ? ((await res.json().catch(() => null)) as {
        client_id?: unknown;
        client_name?: unknown;
        redirect_uris?: unknown;
        token_endpoint_auth_method?: unknown;
        jwks_uri?: unknown;
      } | null)
    : null;
  if (!doc || doc.client_id !== clientId || !Array.isArray(doc.redirect_uris)) return null;
  const client: Client = {
    client_id: clientId,
    name: typeof doc.client_name === "string" ? doc.client_name : new URL(clientId).hostname,
    redirect_uris_json: JSON.stringify(doc.redirect_uris),
    jwks_uri: doc.token_endpoint_auth_method === "private_key_jwt" && typeof doc.jwks_uri === "string" ? doc.jwks_uri : null,
  };
  await saveClient(env, client);
  return client;
}

/** Exact match, except that a loopback redirect (a coding agent's CLI) may use any port. */
function redirectAllowed(registered: string, candidate: string): boolean {
  if (registered === candidate) return true;
  const loopback = (u: URL) => ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  try {
    const a = new URL(registered);
    const b = new URL(candidate);
    return loopback(a) && loopback(b) && a.protocol === b.protocol && a.pathname === b.pathname;
  } catch {
    return false;
  }
}

interface AuthorizeRequest {
  client: Client;
  params: Record<(typeof OAUTH_PARAMS)[number], string>;
}

async function readAuthorizeRequest(env: Env, source: URLSearchParams): Promise<AuthorizeRequest | Response> {
  const params = Object.fromEntries(OAUTH_PARAMS.map((k) => [k, source.get(k) ?? ""])) as AuthorizeRequest["params"];
  if (!params.client_id || !params.redirect_uri || !params.code_challenge || params.code_challenge_method !== "S256") {
    return oauthError("invalid_request", "client_id, redirect_uri and an S256 code_challenge are required");
  }
  if (params.resource && params.resource !== resourceUrl(env)) return oauthError("invalid_target", `resource must be ${resourceUrl(env)}`);
  const client = await findClient(env, params.client_id);
  if (!client) return oauthError("unauthorized_client", "Unknown client");
  const allowed = JSON.parse(client.redirect_uris_json) as string[];
  if (!allowed.some((u) => redirectAllowed(u, params.redirect_uri))) return oauthError("invalid_redirect_uri", "redirect_uri is not registered");
  return { client, params };
}

/** Only the owner, signed in through Cloudflare Access, may connect assistants. */
async function ownerSignedIn(request: Request, env: Env): Promise<boolean> {
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return false;
  const token = request.headers.get("cf-access-jwt-assertion") ?? "";
  const claims = await verifyJwt(token, {
    jwksUrl: `https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`,
    iss: `https://${env.ACCESS_TEAM_DOMAIN}`,
    aud: env.ACCESS_AUD,
  });
  return claims?.email?.toLowerCase() === env.OWNER_EMAIL.toLowerCase();
}

async function hmac(env: Env, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.HMAC_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload))));
}

/** Ties the sign-in form to this exact OAuth request for 10 minutes, so it can't be forged or replayed. */
async function pageToken(env: Env, req: AuthorizeRequest, exp: number): Promise<string> {
  return `${exp}.${await hmac(env, [exp, ...OAUTH_PARAMS.map((k) => req.params[k])].join("\n"))}`;
}

async function pageTokenValid(env: Env, req: AuthorizeRequest, token: string): Promise<boolean> {
  const exp = Number(token.split(".")[0]);
  return exp > Date.now() && exp <= Date.now() + PAGE_TTL_MS && token === (await pageToken(env, req, exp));
}

function guessApp(clientName: string): App {
  const n = clientName.toLowerCase();
  if (n.includes("chatgpt") || n.includes("openai")) return "chatgpt";
  if (n.includes("claude code") || n.includes("codex") || n.includes("cursor") || n.includes("cli")) return "coding";
  if (n.includes("claude")) return "claude";
  if (n.includes("gemini") || n.includes("google")) return "gemini";
  if (n.includes("muse") || n.includes("meta")) return "muse";
  return "other";
}

async function showSignin(env: Env, req: AuthorizeRequest, draft?: { name: string; slug: string; app: App }, error?: string): Promise<Response> {
  const agents = await allAgents(env);
  const app = draft?.app ?? guessApp(req.client.name);
  const sameApp = agents.filter((a) => a.app === app).at(-1);
  const name = draft?.name ?? req.client.name;
  return renderSignin(
    env,
    {
      clientName: req.client.name,
      agents,
      preselect: draft || !sameApp ? "new" : sameApp.id,
      draft: { name, slug: draft?.slug ?? slugify(name), app },
      hidden: { ...req.params, page: await pageToken(env, req, Date.now() + PAGE_TTL_MS) },
      ...(error ? { error } : {}),
    },
    error ? 400 : 200,
  );
}

const slugify = (name: string): string =>
  name.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join("-").replace(/^[^a-z]*/, "").slice(0, 30).replace(/-$/, "") || "assistant";

/** Creates the agent typed into the sign-in page, or explains why it can't. */
async function createAgent(env: Env, draft: { name: string; slug: string; app: App }): Promise<Agent | string> {
  if (!draft.name.trim()) return "Give the assistant a name.";
  if (!/^[a-z][a-z0-9-]{1,29}$/.test(draft.slug)) return "Addresses are 2–30 lowercase letters, digits or dashes, starting with a letter.";
  const reserved = ["agents", "owner", "postmaster", env.OWNER_EMAIL.split("@")[0]?.toLowerCase()];
  if (reserved.includes(draft.slug)) return `${draft.slug}@${env.DOMAIN} is reserved.`;
  const agent: Agent = { id: randomId("agt"), slug: draft.slug, name: draft.name.trim().slice(0, 40), app: draft.app, read_seq: 0, created_at: Date.now() };
  const res = await env.DB.prepare("INSERT OR IGNORE INTO agents (id, slug, name, app, read_seq, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)")
    .bind(agent.id, agent.slug, agent.name, agent.app, agent.created_at)
    .run();
  return res.meta.changes === 1 ? agent : `${draft.slug}@${env.DOMAIN} is taken. Pick it from the list or choose another address.`;
}

/** GET shows the sign-in page; POST (from that page) binds the assistant to the chosen agent. */
export async function authorize(request: Request, env: Env): Promise<Response> {
  if (!(await ownerSignedIn(request, env))) return oauthError("access_denied", "Sign in as the Mailroom owner first.", 403);
  const form = request.method === "POST" ? new URLSearchParams(await request.text()) : null;
  const req = await readAuthorizeRequest(env, form ?? new URL(request.url).searchParams);
  if (req instanceof Response) return req;
  if (!form) return showSignin(env, req);

  if (!(await pageTokenValid(env, req, form.get("page") ?? ""))) {
    return oauthError("access_denied", "This sign-in page expired. Go back to your assistant and connect again.", 403);
  }
  const choice = form.get("agent") ?? "";
  let agent: Agent | string | null;
  if (choice === "new") {
    const app = form.get("app") ?? "";
    const draft = { name: form.get("name") ?? "", slug: (form.get("slug") ?? "").trim().toLowerCase(), app: isApp(app) ? app : "other" };
    agent = await createAgent(env, draft);
    if (typeof agent === "string") return showSignin(env, req, draft, agent);
  } else {
    agent = await getAgent(env, choice);
    if (!agent) return showSignin(env, req, undefined, "That assistant no longer exists. Pick another.");
  }

  const code = randomId("code");
  await env.DB.prepare(
    "INSERT INTO grants (hash, kind, client_id, agent_id, expires_at, redirect_uri, code_challenge) VALUES (?1, 'code', ?2, ?3, ?4, ?5, ?6)",
  )
    .bind(await sha256Hex(code), req.client.client_id, agent.id, Date.now() + CODE_TTL_MS, req.params.redirect_uri, req.params.code_challenge)
    .run();
  const back = new URL(req.params.redirect_uri);
  back.searchParams.set("code", code);
  if (req.params.state) back.searchParams.set("state", req.params.state);
  back.searchParams.set("iss", env.ORIGIN);
  return new Response(null, { status: 303, headers: { Location: back.toString(), "Cache-Control": "no-store" } });
}

interface Grant {
  hash: string;
  kind: "code" | "access" | "refresh";
  client_id: string;
  agent_id: string;
  expires_at: number;
  redirect_uri: string | null;
  code_challenge: string | null;
}

/** Takes a grant out of the table (codes and refresh tokens are single-use). */
async function takeGrant(env: Env, secret: string, kind: "code" | "refresh"): Promise<Grant | null> {
  const hash = await sha256Hex(secret);
  const grant = await env.DB.prepare("SELECT * FROM grants WHERE hash = ?1 AND kind = ?2").bind(hash, kind).first<Grant>();
  if (!grant) return null;
  await env.DB.prepare("DELETE FROM grants WHERE hash = ?1").bind(hash).run();
  return grant.expires_at > Date.now() ? grant : null;
}

async function issueTokens(env: Env, clientId: string, agentId: string): Promise<Response> {
  const access = `mr_at_${randomId("t")}`;
  const refresh = `mr_rt_${randomId("t")}`;
  const now = Date.now();
  const insert = "INSERT INTO grants (hash, kind, client_id, agent_id, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)";
  await env.DB.batch([
    env.DB.prepare("DELETE FROM grants WHERE agent_id = ?1 AND expires_at < ?2").bind(agentId, now),
    env.DB.prepare(insert).bind(await sha256Hex(access), "access", clientId, agentId, now + ACCESS_TTL_MS),
    env.DB.prepare(insert).bind(await sha256Hex(refresh), "refresh", clientId, agentId, now + REFRESH_TTL_MS),
  ]);
  return Response.json(
    { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_MS / 1000, refresh_token: refresh, scope: SCOPES.join(" ") },
    { headers: { "Cache-Control": "no-store" } },
  );
}

async function sha256Base64Url(input: string): Promise<string> {
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input))));
}

/** A client that registered a signing key must prove it holds it (ChatGPT does this). */
async function clientProven(env: Env, client: Client | null, form: URLSearchParams): Promise<boolean> {
  if (!client?.jwks_uri) return true;
  if (form.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") return false;
  const claims = await verifyJwt(form.get("client_assertion") ?? "", {
    jwksUrl: client.jwks_uri,
    iss: client.client_id,
    aud: `${env.ORIGIN}/oauth/token`,
  });
  return claims?.sub === client.client_id;
}

export async function token(request: Request, env: Env): Promise<Response> {
  const form = (request.headers.get("content-type") ?? "").includes("application/json")
    ? new URLSearchParams((await request.json().catch(() => ({}))) as Record<string, string>)
    : new URLSearchParams(await request.text());
  const grantType = form.get("grant_type");

  if (grantType === "refresh_token") {
    const grant = await takeGrant(env, form.get("refresh_token") ?? "", "refresh");
    if (!grant || (form.get("client_id") && form.get("client_id") !== grant.client_id)) return oauthError("invalid_grant", "Unknown or expired refresh token");
    if (!(await getAgent(env, grant.agent_id))) return oauthError("invalid_grant", "That assistant was removed");
    return issueTokens(env, grant.client_id, grant.agent_id);
  }
  if (grantType !== "authorization_code") return oauthError("unsupported_grant_type", "Use authorization_code or refresh_token");

  const grant = await takeGrant(env, form.get("code") ?? "", "code");
  if (!grant) return oauthError("invalid_grant", "Unknown, used or expired code");
  const redirect = form.get("redirect_uri");
  if (redirect && grant.redirect_uri && !redirectAllowed(grant.redirect_uri, redirect)) return oauthError("invalid_grant", "redirect_uri mismatch");
  if ((await sha256Base64Url(form.get("code_verifier") ?? "")) !== grant.code_challenge) return oauthError("invalid_grant", "PKCE check failed");
  const client = await env.DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?1").bind(grant.client_id).first<Client>();
  if (!(await clientProven(env, client, form))) return oauthError("invalid_client", "Client authentication failed", 401);
  return issueTokens(env, grant.client_id, grant.agent_id);
}

/** The agent behind a request's bearer token, or null. */
export async function authenticate(request: Request, env: Env): Promise<Agent | null> {
  const header = request.headers.get("authorization") ?? "";
  if (!/^bearer /i.test(header)) return null;
  const grant = await env.DB.prepare("SELECT agent_id, expires_at FROM grants WHERE hash = ?1 AND kind = 'access'")
    .bind(await sha256Hex(header.slice(7).trim()))
    .first<{ agent_id: string; expires_at: number }>();
  return grant && grant.expires_at > Date.now() ? getAgent(env, grant.agent_id) : null;
}

