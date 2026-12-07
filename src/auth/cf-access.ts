import { base64UrlToBytes } from "../security/crypto.js";
import type { Env } from "../types.js";

export interface CfAccessIdentity {
  email: string;
  sub: string;
  aud: string[];
  iss: string;
  exp: number;
}

interface JwksCacheEntry {
  keys: Array<JsonWebKey & { kid?: string; alg?: string }>;
  fetchedAt: number;
}

const jwksCache = new Map<string, JwksCacheEntry>();
const JWKS_TTL_MS = 5 * 60 * 1000;

export function extractCfAccessJwt(request: Request): string | null {
  const headerJwt = request.headers.get("cf-access-jwt-assertion")?.trim();
  if (headerJwt) return headerJwt;

  const cookie = request.headers.get("cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

async function getAccessJwks(
  teamDomain: string,
  forceRefresh: boolean,
  fetcher: typeof fetch,
): Promise<Array<JsonWebKey & { kid?: string; alg?: string }>> {
  const normDomain = teamDomain.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const cached = jwksCache.get(normDomain);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < JWKS_TTL_MS) {
    return cached.keys;
  }

  const resp = await fetcher(`https://${normDomain}/cdn-cgi/access/certs`, {
    method: "GET",
    redirect: "error",
    headers: { Accept: "application/json" },
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch Cloudflare Access JWKS (${resp.status})`);
  }
  const data = (await resp.json()) as { keys?: Array<JsonWebKey & { kid?: string; alg?: string }> };
  const keys = data.keys ?? [];
  jwksCache.set(normDomain, { keys, fetchedAt: Date.now() });
  return keys;
}

export async function verifyCfAccessJwt(
  token: string,
  env: Pick<Env, "CF_ACCESS_TEAM_DOMAIN" | "CF_ACCESS_AUD">,
  fetcher: typeof fetch = fetch,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ valid: true; identity: CfAccessIdentity } | { valid: false; reason: string }> {
  const teamDomain = env.CF_ACCESS_TEAM_DOMAIN?.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const expectedAud = env.CF_ACCESS_AUD?.trim();
  if (!teamDomain || !expectedAud) {
    return { valid: false, reason: "cf_access_not_configured" };
  }

  const parts = token.split(".");
  if (parts.length !== 3) return { valid: false, reason: "malformed_jwt" };
  const [hdrB64, payB64, sigB64] = parts as [string, string, string];

  let header: { alg?: string; kid?: string };
  let payload: { iss?: string; sub?: string; email?: string; aud?: string | string[]; exp?: number; nbf?: number };
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(hdrB64)));
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payB64)));
  } catch {
    return { valid: false, reason: "invalid_jwt_json" };
  }

  const expectedIss = `https://${teamDomain}`;
  if (payload.iss !== expectedIss) {
    return { valid: false, reason: "iss_mismatch" };
  }

  const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  if (!audList.includes(expectedAud)) {
    return { valid: false, reason: "aud_mismatch" };
  }

  if (!payload.exp || payload.exp <= nowSec) {
    return { valid: false, reason: "jwt_expired" };
  }
  if (payload.nbf && payload.nbf > nowSec + 60) {
    return { valid: false, reason: "jwt_not_yet_valid" };
  }
  if (header.alg !== "RS256") {
    return { valid: false, reason: `unsupported_alg_${header.alg ?? "none"}` };
  }

  let keys = await getAccessJwks(teamDomain, false, fetcher);
  let jwk = header.kid ? keys.find((k) => k.kid === header.kid) : keys[0];
  if (!jwk && header.kid) {
    keys = await getAccessJwks(teamDomain, true, fetcher);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) return { valid: false, reason: "unknown_kid" };

  try {
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${hdrB64}.${payB64}`);
    const sigBytes = base64UrlToBytes(sigB64);
    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      cryptoKey,
      sigBytes as BufferSource,
      signingInput as BufferSource,
    );
    if (!ok) return { valid: false, reason: "invalid_signature" };

    return {
      valid: true,
      identity: {
        email: (payload.email ?? "").toLowerCase(),
        sub: payload.sub ?? "",
        aud: audList,
        iss: payload.iss,
        exp: payload.exp,
      },
    };
  } catch {
    return { valid: false, reason: "verify_exception" };
  }
}

export function clearCfAccessJwksCache(): void {
  jwksCache.clear();
}
