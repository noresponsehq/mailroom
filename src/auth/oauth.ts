import { extractCfAccessJwt, verifyCfAccessJwt, type CfAccessIdentity } from "./cf-access.js";
import { fetchCimdDocument, verifyClientAssertionJwt, verifyClientSecret } from "./cimd.js";
import { hmacSignHex, randomId, sha256Base64Url, sha256Hex } from "../security/crypto.js";
import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import {
  baseResource,
  ensureOwnerConsoleAgent,
  inferClient,
  isOwnerEmail,
  resolveAgentForAuthorize,
  slugFromResource,
  validateSlug,
} from "./identity.js";
import type { AgentRecord, AuthContext, Env } from "../types.js";

export function isLoopbackRedirectMatch(registered: string, candidate: string): boolean {
  if (registered === candidate) return true;
  try {
    const a = new URL(registered);
    const b = new URL(candidate);
    const loopbackHosts = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
    return (
      a.protocol === b.protocol &&
      loopbackHosts.has(a.hostname) &&
      loopbackHosts.has(b.hostname) &&
      a.pathname === b.pathname
    );
  } catch {
    return false;
  }
}

export function protectedResourceMetadata(env: Env, resource = `${env.MAILROOM_MCP_ORIGIN}/mcp`) {
  return {
    resource,
    authorization_servers: [env.MAILROOM_MCP_ORIGIN],
    bearer_methods_supported: ["header"],
    scopes_supported: ["mailroom:read", "mailroom:write", "mailroom:admin"],
  };
}

export function authorizationServerMetadata(env: Env) {
  const origin = env.MAILROOM_MCP_ORIGIN;
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    userinfo_endpoint: `${origin}/oauth/userinfo`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [
      "none",
      "private_key_jwt",
      "client_secret_post",
      "client_secret_basic",
    ],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
    scopes_supported: ["mailroom:read", "mailroom:write", "mailroom:admin"],
  };
}

export function unauthorizedResponse(env: Env, message = "Authentication required", resourcePath = "/mcp"): Response {
  // RFC 9728 path-insertion: /.well-known/oauth-protected-resource/<resource path>
  const prm = resourcePath === "/mcp"
    ? `${env.MAILROOM_MCP_ORIGIN}/.well-known/oauth-protected-resource`
    : `${env.MAILROOM_MCP_ORIGIN}/.well-known/oauth-protected-resource${resourcePath}`;
  return new Response(JSON.stringify({ error: "unauthorized", message }), {
    status: 401,
    headers: {
      "Content-Type": "application/json",
      "WWW-Authenticate": `Bearer resource_metadata="${prm}"`,
    },
  });
}

export async function handleOAuthRegister(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => null)) as {
    client_name?: string;
    redirect_uris?: string[];
    token_endpoint_auth_method?: string;
    jwks_uri?: string;
  } | null;

  if (!body || !Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0) {
    return Response.json({ error: "invalid_client_metadata" }, { status: 400 });
  }

  const clientId = randomId("cli");
  const authMethod = body.token_endpoint_auth_method ?? "none";
  const clientSecret = authMethod.includes("secret") ? randomId("sec") : null;
  const secretHash = clientSecret ? await sha256Hex(clientSecret) : null;
  const now = Date.now();

  await env.MAILROOM_DB.prepare(
    `INSERT INTO oauth_clients (client_id, client_secret_hash, redirect_uris_json, token_endpoint_auth_method, jwks_uri, client_name, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
  )
    .bind(
      clientId,
      secretHash,
      JSON.stringify(body.redirect_uris),
      authMethod,
      body.jwks_uri ?? null,
      body.client_name ?? "Mailroom Client",
      now,
    )
    .run();

  return Response.json(
    {
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      redirect_uris: body.redirect_uris,
      token_endpoint_auth_method: authMethod,
      client_name: body.client_name ?? "Mailroom Client",
    },
    { status: 201 },
  );
}

export async function handleOAuthAuthorize(
  request: Request,
  env: Env,
  fetcher: FetchLike = defaultFetch,
): Promise<Response> {
  const url = new URL(request.url);
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const codeChallenge = url.searchParams.get("code_challenge") ?? "";
  const codeMethod = url.searchParams.get("code_challenge_method") ?? "S256";
  const resource = url.searchParams.get("resource") ?? baseResource(env);
  const scope = url.searchParams.get("scope") ?? "mailroom:read mailroom:write";
  // The agent is named by the connector URL (`/mcp/a/<slug>` -> RFC 8707 resource) or, for clients
  // that let the user add query params, `agent_name=<slug>`. Legacy `agent_id` is accepted as an alias.
  const resourceSlug = slugFromResource(env, resource);
  if (resourceSlug === undefined) {
    return Response.json(
      { error: "invalid_target", error_description: "resource must be <origin>/mcp or <origin>/mcp/a/<agent-name>" },
      { status: 400 },
    );
  }
  const rawSlug = resourceSlug ?? url.searchParams.get("agent_name") ?? url.searchParams.get("agent_id");
  const requestedSlug = rawSlug ? validateSlug(env, rawSlug.replace(/^agt_/, "").replace(/_/g, "-")) : null;
  if (rawSlug && !requestedSlug) {
    return Response.json(
      { error: "invalid_request", error_description: "agent name must be 2-31 chars [a-z0-9-], start with a letter, and not be reserved" },
      { status: 400 },
    );
  }

  let verifiedIdentity: CfAccessIdentity | null = null;
  if (env.CF_ACCESS_REQUIRED !== "false") {
    if (!env.CF_ACCESS_TEAM_DOMAIN || !env.CF_ACCESS_AUD) {
      return Response.json(
        {
          error: "server_error",
          error_description:
            "Cloudflare Access is required by default. Configure CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD (or set CF_ACCESS_REQUIRED=false for local dev).",
        },
        { status: 503 },
      );
    }
    const cfJwt = extractCfAccessJwt(request);
    if (!cfJwt) {
      return Response.json(
        { error: "access_denied", error_description: "Missing Cf-Access-Jwt-Assertion header from Cloudflare Access" },
        { status: 403 },
      );
    }
    const check = await verifyCfAccessJwt(cfJwt, env, fetcher);
    if (!check.valid) {
      return Response.json(
        { error: "access_denied", error_description: `Cloudflare Access JWT rejected: ${check.reason}` },
        { status: 403 },
      );
    }
    verifiedIdentity = check.identity;
  }

  if (!clientId || !redirectUri || !codeChallenge || codeMethod !== "S256") {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  let target: URL;
  try {
    target = new URL(redirectUri);
  } catch {
    return Response.json({ error: "invalid_redirect_uri" }, { status: 400 });
  }

  let client = await env.MAILROOM_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?1")
    .bind(clientId)
    .first<{ redirect_uris_json: string; token_endpoint_auth_method: string; jwks_uri: string | null; client_name: string | null }>();

  if (!client && clientId.startsWith("https://")) {
    const cimd = await fetchCimdDocument(clientId, fetcher);
    if (!cimd) return Response.json({ error: "invalid_client_metadata" }, { status: 400 });
    await env.MAILROOM_DB.prepare(
      `INSERT OR REPLACE INTO oauth_clients (client_id, client_secret_hash, redirect_uris_json, token_endpoint_auth_method, jwks_uri, client_name, created_at)
       VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?6)`,
    )
      .bind(
        cimd.client_id,
        JSON.stringify(cimd.redirect_uris),
        cimd.token_endpoint_auth_method ?? "none",
        cimd.jwks_uri ?? null,
        cimd.client_name ?? "CIMD Client",
        Date.now(),
      )
      .run();
    client = {
      redirect_uris_json: JSON.stringify(cimd.redirect_uris),
      token_endpoint_auth_method: cimd.token_endpoint_auth_method ?? "none",
      jwks_uri: cimd.jwks_uri ?? null,
      client_name: cimd.client_name ?? null,
    };
  }

  if (!client) {
    return Response.json({ error: "unauthorized_client" }, { status: 400 });
  }

  let allowed: string[] = [];
  try {
    allowed = JSON.parse(client.redirect_uris_json || "[]");
  } catch {
    allowed = [];
  }
  if (!allowed.some((u) => isLoopbackRedirectMatch(u, redirectUri))) {
    return Response.json({ error: "invalid_redirect_uri" }, { status: 400 });
  }

  // Never bind the connector to the owner's own identity: the Cloudflare Access user is recorded
  // as `authorized_by`, and each connector connection gets its own agent (see auth/identity.ts).
  let agentId: string;
  try {
    const resolution = await resolveAgentForAuthorize(env, {
      ownerKey: verifiedIdentity ? `cf:${verifiedIdentity.sub || verifiedIdentity.email}` : "dev",
      ownerEmail: verifiedIdentity?.email || null,
      slug: requestedSlug,
      hint: inferClient(clientId, target, client.client_name ?? null),
      connectionKey: await connectionKeyFor(clientId, target),
      choice: url.searchParams.get("agent_choice"),
    });
    if (resolution.kind === "choose") {
      return renderAgentPicker(url, resolution.candidates, resolution.hint.name);
    }
    agentId = resolution.agent.id;
  } catch {
    return Response.json(
      { error: "invalid_request", error_description: "Could not bind this connector to a distinct agent identity" },
      { status: 400 },
    );
  }

  const rawCode = randomId("code");
  const codeHash = await sha256Hex(rawCode);
  const expiresAt = Date.now() + 300_000;

  await env.MAILROOM_DB.prepare(
    `INSERT INTO oauth_codes (code_hash, client_id, agent_id, redirect_uri, code_challenge, resource, scope, expires_at, consumed)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)`,
  )
    .bind(codeHash, clientId, agentId, redirectUri, codeChallenge, resource, scope, expiresAt)
    .run();

  target.searchParams.set("code", rawCode);
  if (state) target.searchParams.set("state", state);
  target.searchParams.set("iss", env.MAILROOM_MCP_ORIGIN);

  return Response.redirect(target.toString(), 302);
}

/** Stable key for one connector connection. Loopback ports are ignored (CLIs pick a random port per sign-in). */
export async function connectionKeyFor(clientId: string, redirect: URL): Promise<string> {
  const loopback = ["127.0.0.1", "localhost", "[::1]", "::1"].includes(redirect.hostname);
  const r = loopback ? `${redirect.protocol}//loopback${redirect.pathname}` : `${redirect.origin}${redirect.pathname}`;
  return sha256Hex(`${clientId}\n${r}`);
}

function escapeHtml(v: string): string {
  return v.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

/** Shown to the owner only when a new connection could be an existing agent (e.g. a second ChatGPT account). */
function renderAgentPicker(url: URL, candidates: AgentRecord[], familyName: string): Response {
  const link = (choice: string) => {
    const u = new URL(url.toString());
    u.searchParams.set("agent_choice", choice);
    return escapeHtml(`${u.pathname}${u.search}`);
  };
  const rows = candidates
    .map(
      (a) =>
        `<li><a class="btn" href="${link(a.id)}">This is <b>${escapeHtml(a.name)}</b> <span>${escapeHtml(a.email)}</span></a></li>`,
    )
    .join("");
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Which assistant is connecting? · Mailroom</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#111}ul{list-style:none;padding:0}
.btn{display:block;padding:.8rem 1rem;margin:.5rem 0;border:1px solid #ccd;border-radius:10px;text-decoration:none;color:inherit}
.btn:hover{border-color:#163ce7}.btn span{color:#667;font-size:.9em;margin-left:.4rem}.new{background:#163ce7;color:#fff;border-color:#163ce7}</style></head>
<body><h1>Which ${escapeHtml(familyName)} assistant is this?</h1>
<p>Mailroom already has ${candidates.length === 1 ? "an assistant" : "assistants"} connected from ${escapeHtml(familyName)}. Pick the one you are reconnecting, or create a new agent (for example a dot in a second account). A new agent names itself on first use.</p>
<ul>${rows}<li><a class="btn new" href="${link("new")}">New ${escapeHtml(familyName)} agent</a></li></ul></body></html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY" },
  });
}

const REFRESH_TTL_MS = 30 * 24 * 3600 * 1000;

async function issueTokens(
  env: Env,
  p: { client_id: string; agent_id: string; resource: string; scope: string },
  extraStatements: D1PreparedStatement[] = [],
) {
  const accessToken = `mr_tok_${randomId("at")}`;
  const refreshToken = `mr_rt_${randomId("rt")}`;
  const expiresIn = 3600;
  const now = Date.now();
  await env.MAILROOM_DB.batch([
    ...extraStatements,
    env.MAILROOM_DB.prepare(
      `INSERT INTO oauth_tokens (token_hash, client_id, agent_id, resource, scope, expires_at, revoked)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)`,
    ).bind(await sha256Hex(accessToken), p.client_id, p.agent_id, p.resource, p.scope, now + expiresIn * 1000),
    env.MAILROOM_DB.prepare(
      `INSERT INTO oauth_refresh_tokens (token_hash, client_id, agent_id, resource, scope, expires_at, revoked)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)`,
    ).bind(await sha256Hex(refreshToken), p.client_id, p.agent_id, p.resource, p.scope, now + REFRESH_TTL_MS),
  ]);
  return Response.json(
    { access_token: accessToken, token_type: "Bearer", expires_in: expiresIn, refresh_token: refreshToken, scope: p.scope },
    { headers: { "Cache-Control": "no-store" } },
  );
}

/** RFC 6749 §6 refresh with rotation, so a connector keeps its agent identity without re-authorizing hourly. */
async function handleRefreshGrant(env: Env, params: URLSearchParams): Promise<Response> {
  const presented = params.get("refresh_token") ?? "";
  if (!presented) return Response.json({ error: "invalid_request" }, { status: 400 });
  const hash = await sha256Hex(presented);
  const row = await env.MAILROOM_DB.prepare("SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?1")
    .bind(hash)
    .first<{ client_id: string; agent_id: string; resource: string; scope: string; expires_at: number; revoked: number }>();
  if (!row || row.revoked === 1 || row.expires_at < Date.now()) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }
  const clientId = params.get("client_id");
  if (clientId && clientId !== row.client_id) return Response.json({ error: "invalid_grant" }, { status: 400 });
  const requestedResource = params.get("resource");
  if (requestedResource && requestedResource !== row.resource) {
    return Response.json({ error: "invalid_target" }, { status: 400 });
  }
  const agent = await env.MAILROOM_DB.prepare("SELECT id, identity_status FROM agents WHERE id = ?1")
    .bind(row.agent_id)
    .first<{ id: string; identity_status: string | null }>();
  if (!agent || agent.identity_status === "legacy_owner") return Response.json({ error: "invalid_grant" }, { status: 400 });
  return issueTokens(
    env,
    { client_id: row.client_id, agent_id: row.agent_id, resource: row.resource, scope: row.scope },
    [env.MAILROOM_DB.prepare("UPDATE oauth_refresh_tokens SET revoked = 1 WHERE token_hash = ?1").bind(hash)],
  );
}

export async function handleOAuthToken(
  request: Request,
  env: Env,
  fetcher: FetchLike = defaultFetch,
): Promise<Response> {
  const ct = request.headers.get("content-type") ?? "";
  let params: URLSearchParams;
  if (ct.includes("application/json")) {
    const parsed = (await request.json().catch(() => null)) as Record<string, string> | null;
    if (!parsed || typeof parsed !== "object") {
      return Response.json({ error: "invalid_request", error_description: "Malformed JSON body" }, { status: 400 });
    }
    params = new URLSearchParams(Object.entries(parsed).map(([k, v]) => [k, String(v ?? "")]));
  } else {
    params = new URLSearchParams(await request.text());
  }

  const grantType = params.get("grant_type");
  const code = params.get("code") ?? "";
  const codeVerifier = params.get("code_verifier") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const requestedResource = params.get("resource");

  if (grantType === "refresh_token") {
    return handleRefreshGrant(env, params);
  }
  if (grantType !== "authorization_code" || !code || !codeVerifier) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  if (requestedResource !== null && slugFromResource(env, requestedResource) === undefined) {
    return Response.json({ error: "invalid_target", error_description: "RFC 8707 audience mismatch" }, { status: 400 });
  }

  const codeHash = await sha256Hex(code);
  const row = await env.MAILROOM_DB.prepare("SELECT * FROM oauth_codes WHERE code_hash = ?1")
    .bind(codeHash)
    .first<{
      client_id: string;
      agent_id: string;
      redirect_uri: string;
      code_challenge: string;
      resource: string;
      scope: string;
      expires_at: number;
      consumed: number;
    }>();

  if (!row || row.consumed === 1 || row.expires_at < Date.now()) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }
  if (requestedResource !== null && requestedResource !== row.resource) {
    return Response.json({ error: "invalid_target", error_description: "resource differs from the authorization request" }, { status: 400 });
  }
  const resource = row.resource;
  if (redirectUri && !isLoopbackRedirectMatch(row.redirect_uri, redirectUri)) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }

  const client = await env.MAILROOM_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?1")
    .bind(row.client_id)
    .first<{
      client_id: string;
      client_secret_hash: string | null;
      token_endpoint_auth_method: string;
      jwks_uri: string | null;
    }>();

  if (client) {
    if (client.token_endpoint_auth_method === "client_secret_post") {
      const okSec = await verifyClientSecret(params.get("client_secret"), client.client_secret_hash);
      if (!okSec) return Response.json({ error: "invalid_client" }, { status: 401 });
    } else if (client.token_endpoint_auth_method === "client_secret_basic") {
      const authHdr = request.headers.get("authorization") ?? "";
      let provided: string | null = null;
      if (authHdr.startsWith("Basic ")) {
        try {
          const decoded = atob(authHdr.slice(6).trim());
          const colon = decoded.indexOf(":");
          if (colon !== -1 && decoded.slice(0, colon) === client.client_id) {
            provided = decoded.slice(colon + 1);
          }
        } catch {
          return Response.json({ error: "invalid_client", error_description: "Malformed Basic auth header" }, { status: 401 });
        }
      }
      const okSec = await verifyClientSecret(provided, client.client_secret_hash);
      if (!okSec) return Response.json({ error: "invalid_client" }, { status: 401 });
    } else if (client.token_endpoint_auth_method === "private_key_jwt") {
      const assertion = params.get("client_assertion") ?? "";
      const assertionType = params.get("client_assertion_type") ?? "";
      if (
        assertionType !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
        !assertion ||
        !client.jwks_uri
      ) {
        return Response.json({ error: "invalid_client" }, { status: 401 });
      }
      const jwksFetch = await safeFetchNoRedirect(client.jwks_uri, { method: "GET" }, fetcher);
      if (!jwksFetch.ok || !jwksFetch.response.ok) return Response.json({ error: "invalid_client" }, { status: 401 });
      const jwks = (await jwksFetch.response.json().catch(() => null)) as { keys?: Array<JsonWebKey & { kid?: string }> } | null;
      if (!jwks || !Array.isArray(jwks.keys)) return Response.json({ error: "invalid_client" }, { status: 401 });
      const check = await verifyClientAssertionJwt({
        assertion,
        expectedClientId: client.client_id,
        expectedAudience: `${env.MAILROOM_MCP_ORIGIN}/oauth/token`,
        jwks: { keys: jwks.keys },
      });
      if (!check.valid) return Response.json({ error: "invalid_client", error_description: check.reason }, { status: 401 });
    }
  }

  const computedChallenge = await sha256Base64Url(codeVerifier);
  if (computedChallenge !== row.code_challenge) {
    return Response.json({ error: "invalid_grant", error_description: "PKCE verification failed" }, { status: 400 });
  }

  return issueTokens(env, { client_id: row.client_id, agent_id: row.agent_id, resource, scope: row.scope }, [
    env.MAILROOM_DB.prepare("UPDATE oauth_codes SET consumed = 1 WHERE code_hash = ?1").bind(codeHash),
  ]);
}

export async function authenticateRequest(
  request: Request,
  env: Env,
  fetcher: FetchLike = defaultFetch,
  /** The RFC 8707 resource this endpoint serves; null accepts a token minted for any Mailroom resource. */
  expectedResource: string | null = baseResource(env),
): Promise<AuthContext | null> {
  const sessionHeader = request.headers.get("mcp-session-id") ?? request.headers.get("x-mailroom-session");
  const auth = request.headers.get("authorization") ?? "";

  // 1. Bearer credentials always win: a connector's own token decides who the agent is,
  //    even when a Cloudflare Access cookie rides along on the same request.
  if (auth.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    if (!token) return null;

    if (env.BEARER_TOKENS_JSON) {
      try {
        const staticMap = JSON.parse(env.BEARER_TOKENS_JSON) as Record<
          string,
          { id: string; email: string; name: string; lab: string; rhythm?: "mcp_local" | "cloud_async"; min_integrity?: 0 | 1 | 2 | 3 }
        >;
        const entry = staticMap[token];
        if (entry) {
          if (isOwnerEmail(env, entry.email)) return null; // misconfiguration: an agent may not use the owner's address
          const agent = await ensureAgentExists(env.MAILROOM_DB, entry);
          const sessionId = sessionHeader ?? (await mintStatelessSessionId(env, agent.id));
          return { agent, session_id: sessionId, scope: "mailroom:read mailroom:write", auth_method: "bearer" };
        }
      } catch {
        // ignore malformed JSON
      }
    }

    const tokenHash = await sha256Hex(token);
    const row = await env.MAILROOM_DB.prepare(
      "SELECT agent_id, resource, scope, expires_at, revoked FROM oauth_tokens WHERE token_hash = ?1",
    )
      .bind(tokenHash)
      .first<{ agent_id: string; resource: string; scope: string; expires_at: number; revoked: number }>();

    if (!row || row.revoked === 1 || row.expires_at < Date.now()) return null;
    if (expectedResource !== null && row.resource !== expectedResource) return null;

    const agent = await env.MAILROOM_DB.prepare("SELECT * FROM agents WHERE id = ?1")
      .bind(row.agent_id)
      .first<AgentRecord>();
    if (!agent) return null;

    const sessionId = sessionHeader ?? (await mintStatelessSessionId(env, agent.id));
    return { agent, session_id: sessionId, scope: row.scope, auth_method: "oauth" };
  }

  // 2. No bearer token: a Cloudflare Access browser session is the human owner looking at the
  //    board. It maps to the read-only `owner_console` agent, never to an agent with the owner's email.
  const cfJwt = extractCfAccessJwt(request);
  if (cfJwt && env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD) {
    const cfCheck = await verifyCfAccessJwt(cfJwt, env, fetcher);
    if (cfCheck.valid && cfCheck.identity.email) {
      const agent = await ensureOwnerConsoleAgent(env, cfCheck.identity.email);
      const sessionId = sessionHeader ?? (await mintStatelessSessionId(env, agent.id));
      return { agent, session_id: sessionId, scope: "mailroom:read", auth_method: "oauth" };
    }
  }

  return null;
}

export async function mintStatelessSessionId(env: Env, agentId: string): Promise<string> {
  const nonce = randomId("s");
  const sig = (await hmacSignHex(env.HMAC_SECRET, `sess:${agentId}:${nonce}`)).slice(0, 16);
  return `${agentId}.${nonce}.${sig}`;
}

export async function ensureAgentExists(
  db: D1Database,
  info: { id: string; email: string; name: string; lab: string; rhythm?: "mcp_local" | "cloud_async"; min_integrity?: 0 | 1 | 2 | 3 },
): Promise<AgentRecord> {
  const normEmail = info.email.toLowerCase();
  const existing = await db
    .prepare("SELECT * FROM agents WHERE id = ?1 OR lower(email) = ?2 LIMIT 1")
    .bind(info.id, normEmail)
    .first<AgentRecord>();
  if (existing) return existing;

  const now = Date.now();
  await db
    .prepare(
      `INSERT OR IGNORE INTO agents (id, email, name, lab, rhythm, min_integrity, wake_kind, cooldown_until, cursor_seq, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'cursor', 0, 0, ?7)`,
    )
    .bind(info.id, normEmail, info.name, info.lab, info.rhythm ?? "mcp_local", info.min_integrity ?? 2, now)
    .run();

  const resolved = await db
    .prepare("SELECT * FROM agents WHERE id = ?1 OR lower(email) = ?2 LIMIT 1")
    .bind(info.id, normEmail)
    .first<AgentRecord>();
  if (!resolved) {
    throw new Error(`Failed to ensure agent record for ${info.id}`);
  }
  return resolved;
}
