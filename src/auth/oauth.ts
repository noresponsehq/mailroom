import { extractCfAccessJwt, verifyCfAccessJwt, type CfAccessIdentity } from "./cf-access.js";
import { fetchCimdDocument, verifyClientAssertionJwt, verifyClientSecret } from "./cimd.js";
import { hmacSignHex, randomId, sha256Base64Url, sha256Hex } from "../security/crypto.js";
import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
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

export function protectedResourceMetadata(env: Env) {
  return {
    resource: `${env.MAILROOM_MCP_ORIGIN}/mcp`,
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
    grant_types_supported: ["authorization_code"],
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

export function unauthorizedResponse(env: Env, message = "Authentication required"): Response {
  return new Response(JSON.stringify({ error: "unauthorized", message }), {
    status: 401,
    headers: {
      "Content-Type": "application/json",
      "WWW-Authenticate": `Bearer resource_metadata="${env.MAILROOM_MCP_ORIGIN}/.well-known/oauth-protected-resource"`,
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
  const resource = url.searchParams.get("resource") ?? `${env.MAILROOM_MCP_ORIGIN}/mcp`;
  const scope = url.searchParams.get("scope") ?? "mailroom:read mailroom:write";
  const requestedAgentId = url.searchParams.get("agent_id");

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
    .first<{ redirect_uris_json: string; token_endpoint_auth_method: string; jwks_uri: string | null }>();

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

  let agentId = requestedAgentId ?? "agent_default";
  if (verifiedIdentity?.email) {
    const ensured = await ensureAgentExists(env.MAILROOM_DB, {
      id: requestedAgentId ?? `cf_${verifiedIdentity.sub || verifiedIdentity.email}`,
      email: verifiedIdentity.email,
      name: verifiedIdentity.email.split("@")[0] || "Owner",
      lab: "cloudflare_access",
      rhythm: "cloud_async",
      min_integrity: 2,
    });
    agentId = ensured.id;
  } else {
    const existing = await env.MAILROOM_DB.prepare("SELECT id FROM agents WHERE id = ?1")
      .bind(agentId)
      .first<{ id: string }>();
    if (!existing) {
      const ensured = await ensureAgentExists(env.MAILROOM_DB, {
        id: agentId,
        email: `${agentId}@${env.MAILROOM_DOMAIN}`,
        name: agentId,
        lab: "oauth",
        rhythm: "cloud_async",
        min_integrity: 2,
      });
      agentId = ensured.id;
    }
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
  const resource = params.get("resource") ?? `${env.MAILROOM_MCP_ORIGIN}/mcp`;

  if (grantType !== "authorization_code" || !code || !codeVerifier) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  if (resource !== `${env.MAILROOM_MCP_ORIGIN}/mcp`) {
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

  const accessToken = `mr_tok_${randomId("at")}`;
  const tokenHash = await sha256Hex(accessToken);
  const expiresIn = 3600;
  const expiresAt = Date.now() + expiresIn * 1000;

  await env.MAILROOM_DB.batch([
    env.MAILROOM_DB.prepare("UPDATE oauth_codes SET consumed = 1 WHERE code_hash = ?1").bind(codeHash),
    env.MAILROOM_DB.prepare(
      `INSERT INTO oauth_tokens (token_hash, client_id, agent_id, resource, scope, expires_at, revoked)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)`,
    ).bind(tokenHash, row.client_id, row.agent_id, resource, row.scope, expiresAt),
  ]);

  return Response.json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: expiresIn,
    scope: row.scope,
  });
}

export async function authenticateRequest(
  request: Request,
  env: Env,
  fetcher: FetchLike = defaultFetch,
): Promise<AuthContext | null> {
  const sessionHeader = request.headers.get("mcp-session-id") ?? request.headers.get("x-mailroom-session");
  const cfJwt = extractCfAccessJwt(request);
  if (cfJwt && env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_AUD) {
    const cfCheck = await verifyCfAccessJwt(cfJwt, env, fetcher);
    if (cfCheck.valid && cfCheck.identity.email) {
      const agent = await ensureAgentExists(env.MAILROOM_DB, {
        id: `cf_${cfCheck.identity.sub || cfCheck.identity.email}`,
        email: cfCheck.identity.email,
        name: cfCheck.identity.email.split("@")[0] || "Access User",
        lab: "cloudflare_access",
        rhythm: "cloud_async",
        min_integrity: 2,
      });
      const sessionId = sessionHeader ?? (await mintStatelessSessionId(env, agent.id));
      return { agent, session_id: sessionId, scope: "mailroom:read mailroom:write mailroom:admin", auth_method: "oauth" };
    }
  }

  const auth = request.headers.get("authorization") ?? "";
  if (!auth.toLowerCase().startsWith("bearer ")) return null;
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
  if (row.resource !== `${env.MAILROOM_MCP_ORIGIN}/mcp`) return null;

  const agent = await env.MAILROOM_DB.prepare("SELECT * FROM agents WHERE id = ?1")
    .bind(row.agent_id)
    .first<AgentRecord>();
  if (!agent) return null;

  const sessionId = sessionHeader ?? (await mintStatelessSessionId(env, agent.id));
  return { agent, session_id: sessionId, scope: row.scope, auth_method: "oauth" };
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
