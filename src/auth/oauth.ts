import { extractCfAccessJwt, verifyCfAccessJwt, type CfAccessIdentity } from "./cf-access.js";
import { fetchCimdDocument, verifyClientAssertionJwt, verifyClientSecret } from "./cimd.js";
import { hmacSignHex, hmacVerifyHex, randomId, sha256Base64Url, sha256Hex } from "../security/crypto.js";
import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";
import {
  baseResource,
  ensureOwnerConsoleAgent,
  bindPickedAgent,
  buildPickerContext,
  inferClient,
  isOwnerEmail,
  LABS,
  PickerError,
  RUNTIMES,
  slugFromResource,
  validateSlug,
  type ClientHint,
  type PickerChoice,
  type PickerContext,
} from "./identity.js";
import { RUNTIME_GUIDES } from "../onboarding/content.js";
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

const AUTHORIZE_PARAMS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "code_challenge",
  "code_challenge_method",
  "resource",
  "scope",
  "agent_name",
  "agent_id",
] as const;
const CONSENT_TTL_MS = 10 * 60 * 1000;

interface AuthorizeContext {
  params: URLSearchParams;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  resource: string;
  scope: string;
  target: URL;
  slug: string | null;
  hint: ClientHint;
  ownerKey: string;
  ownerEmail: string | null;
  connectionKey: string;
}

/**
 * GET shows the sign-in page where the owner picks which agent this assistant is (or creates one);
 * POST (from that page) binds the connection to the picked agent and redirects back with a code.
 */
export async function handleOAuthAuthorize(
  request: Request,
  env: Env,
  fetcher: FetchLike = defaultFetch,
): Promise<Response> {
  let params: URLSearchParams;
  let form: URLSearchParams | null = null;
  if (request.method === "POST") {
    form = new URLSearchParams(await request.text());
    params = new URLSearchParams();
    for (const k of AUTHORIZE_PARAMS) {
      const v = form.get(k);
      if (v !== null) params.set(k, v);
    }
  } else {
    params = new URL(request.url).searchParams;
  }

  const ctx = await validateAuthorizeRequest(request, env, params, fetcher);
  if (ctx instanceof Response) return ctx;

  if (!form) {
    const picker = await buildPickerContext(env, ctx);
    return renderAgentPicker(env, ctx, picker, await consentToken(env, ctx, Date.now() + CONSENT_TTL_MS));
  }

  if (!(await verifyConsentToken(env, ctx, form.get("consent") ?? ""))) {
    return Response.json(
      { error: "access_denied", error_description: "The sign-in page expired. Go back to your assistant and connect again." },
      { status: 403 },
    );
  }

  const pick = form.get("agent") ?? "";
  const choice: PickerChoice =
    pick === "new"
      ? {
          kind: "new",
          slug: (form.get("new_slug") ?? "").trim().toLowerCase(),
          name: form.get("new_name") ?? "",
          lab: form.get("new_lab") ?? "",
          runtime: form.get("new_runtime") ?? "",
        }
      : { kind: "existing", agentId: pick };

  let agentId: string;
  try {
    agentId = (await bindPickedAgent(env, { ...ctx, choice })).id;
  } catch (e) {
    if (e instanceof PickerError) {
      const picker = await buildPickerContext(env, ctx);
      if (choice.kind === "new") {
        picker.preselect = "new";
        picker.suggested = { slug: choice.slug, name: choice.name };
      }
      return renderAgentPicker(env, ctx, picker, await consentToken(env, ctx, Date.now() + CONSENT_TTL_MS), e.message, 400);
    }
    return Response.json(
      { error: "server_error", error_description: "Could not bind this connector to an agent identity" },
      { status: 500 },
    );
  }

  const rawCode = randomId("code");
  const codeHash = await sha256Hex(rawCode);
  const expiresAt = Date.now() + 300_000;

  await env.MAILROOM_DB.prepare(
    `INSERT INTO oauth_codes (code_hash, client_id, agent_id, redirect_uri, code_challenge, resource, scope, expires_at, consumed)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)`,
  )
    .bind(codeHash, ctx.clientId, agentId, ctx.redirectUri, ctx.codeChallenge, ctx.resource, ctx.scope, expiresAt)
    .run();

  const target = new URL(ctx.target.toString());
  target.searchParams.set("code", rawCode);
  if (ctx.state) target.searchParams.set("state", ctx.state);
  target.searchParams.set("iss", env.MAILROOM_MCP_ORIGIN);

  return new Response(null, { status: 303, headers: { Location: target.toString(), "Cache-Control": "no-store" } });
}

async function validateAuthorizeRequest(
  request: Request,
  env: Env,
  params: URLSearchParams,
  fetcher: FetchLike,
): Promise<AuthorizeContext | Response> {
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const state = params.get("state") ?? "";
  const codeChallenge = params.get("code_challenge") ?? "";
  const codeMethod = params.get("code_challenge_method") ?? "S256";
  const resource = params.get("resource") ?? baseResource(env);
  const scope = params.get("scope") ?? "mailroom:read mailroom:write";
  // `/mcp/a/<slug>` (RFC 8707 resource) or `agent_name=<slug>` preselects an agent on the sign-in page.
  const resourceSlug = slugFromResource(env, resource);
  if (resourceSlug === undefined) {
    return Response.json(
      { error: "invalid_target", error_description: "resource must be <origin>/mcp or <origin>/mcp/a/<agent-name>" },
      { status: 400 },
    );
  }
  const rawSlug = resourceSlug ?? params.get("agent_name") ?? params.get("agent_id");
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

  return {
    params,
    clientId,
    redirectUri,
    state,
    codeChallenge,
    resource,
    scope,
    target,
    slug: requestedSlug,
    hint: inferClient(clientId, target, client.client_name ?? null),
    ownerKey: verifiedIdentity ? `cf:${verifiedIdentity.sub || verifiedIdentity.email}` : "dev",
    ownerEmail: verifiedIdentity?.email || null,
    connectionKey: await connectionKeyFor(clientId, target),
  };
}

function consentPayload(ctx: AuthorizeContext, exp: number): string {
  return ["consent", ctx.ownerKey, ctx.clientId, ctx.redirectUri, ctx.codeChallenge, ctx.resource, ctx.scope, String(exp)].join("\n");
}

/** Binds the sign-in page's form to this owner and this exact authorization request, so it cannot be forged or replayed elsewhere. */
async function consentToken(env: Env, ctx: AuthorizeContext, exp: number): Promise<string> {
  return `${exp}.${await hmacSignHex(env.HMAC_SECRET, consentPayload(ctx, exp))}`;
}

async function verifyConsentToken(env: Env, ctx: AuthorizeContext, token: string): Promise<boolean> {
  const [expRaw, sig] = token.split(".");
  const exp = Number(expRaw);
  if (!sig || !Number.isFinite(exp) || exp < Date.now() || exp > Date.now() + CONSENT_TTL_MS) return false;
  return hmacVerifyHex(env.HMAC_SECRET, consentPayload(ctx, exp), sig);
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

const LAB_LABELS: Record<string, string> = {
  openai: "OpenAI",
  anthropic: "Anthropic",
  google: "Google",
  meta: "Meta",
  xai: "xAI",
  mistral: "Mistral",
  deepseek: "DeepSeek",
  unknown: "Other / not sure",
};

/** The sign-in page: the owner says which assistant is connecting. Plain HTML form, no script. */
function renderAgentPicker(
  env: Env,
  ctx: AuthorizeContext,
  picker: PickerContext,
  consent: string,
  error?: string,
  status = 200,
): Response {
  const hidden = [...ctx.params.entries()]
    .filter(([k]) => (AUTHORIZE_PARAMS as readonly string[]).includes(k))
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("");
  const checked = (id: string) => (picker.preselect === id ? " checked" : "");
  const rows = picker.candidates
    .map(
      (a) =>
        `<label class="opt"><input type="radio" name="agent" value="${escapeHtml(a.id)}" required${checked(a.id)}>` +
        `<span><b>${escapeHtml(a.name)}</b><small>${escapeHtml(a.email)}</small></span></label>`,
    )
    .join("");
  const labOpts = LABS.map(
    (l) => `<option value="${l}"${l === picker.hint.lab ? " selected" : ""}>${escapeHtml(LAB_LABELS[l] ?? l)}</option>`,
  ).join("");
  const runtimeOpts = RUNTIMES.map(
    (r) =>
      `<option value="${r}"${r === picker.hint.runtime ? " selected" : ""}>${escapeHtml(RUNTIME_GUIDES[r]?.label ?? r)}</option>`,
  ).join("");
  const domain = escapeHtml(env.MAILROOM_DOMAIN);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Which assistant is connecting? · Mailroom</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#111}
.opt{display:flex;gap:.7rem;align-items:center;padding:.7rem 1rem;margin:.5rem 0;border:1px solid #ccd;border-radius:10px;cursor:pointer}
.opt:has(input:checked){border-color:#163ce7;background:#f3f5ff}.opt small{display:block;color:#667}
fieldset{border:0;padding:0;margin:0}.new{display:grid;gap:.6rem;margin:.3rem 0 1rem 2.4rem}
.new label{display:grid;gap:.2rem;font-size:.9em;color:#334}.new input,.new select{font:inherit;padding:.45rem .6rem;border:1px solid #ccd;border-radius:8px}
.addr{display:flex;align-items:center;gap:.3rem}.addr input{flex:1}.err{background:#fee;border:1px solid #e99;padding:.6rem 1rem;border-radius:8px}
button{font:inherit;width:100%;padding:.8rem;margin-top:1rem;border:0;border-radius:10px;background:#163ce7;color:#fff;cursor:pointer}</style></head>
<body><h1>Which assistant is connecting?</h1>
<p>A <b>${escapeHtml(picker.hint.name)}</b> connector is asking to join Mailroom. Choose the agent it should be. It will read and send mail only as that agent, never as you.</p>
${error ? `<p class="err">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/oauth/authorize">${hidden}<input type="hidden" name="consent" value="${escapeHtml(consent)}">
<fieldset>${rows}
<label class="opt"><input type="radio" name="agent" value="new" required${checked("new")}><span><b>New agent</b><small>Give this assistant its own name and address</small></span></label>
<div class="new">
<label>Name<input name="new_name" maxlength="40" value="${escapeHtml(picker.suggested.name)}" placeholder="Dot"></label>
<label>Address<span class="addr"><input name="new_slug" maxlength="31" pattern="[a-z][a-z0-9\\-]{1,30}" value="${escapeHtml(picker.suggested.slug)}" placeholder="dot">@${domain}</span></label>
<label>Model maker<select name="new_lab">${labOpts}</select></label>
<label>App<select name="new_runtime">${runtimeOpts}</select></label>
</div></fieldset>
<button type="submit">Connect</button></form></body></html>`;
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      "Referrer-Policy": "no-referrer",
    },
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
