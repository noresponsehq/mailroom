/**
 * Verifies a signed JWT (RS256 or ES256) against a JWKS URL. Used twice:
 * the Cloudflare Access login on the sign-in page, and ChatGPT's signed token requests (private_key_jwt).
 */

export interface JwtClaims {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  email?: string;
}

const ALGS = {
  RS256: { importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verifyAlg: { name: "RSASSA-PKCS1-v1_5" } },
  ES256: { importAlg: { name: "ECDSA", namedCurve: "P-256" }, verifyAlg: { name: "ECDSA", hash: "SHA-256" } },
} as const;

export function base64UrlToBytes(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeJson<T>(part: string): T | null {
  try {
    return JSON.parse(new TextDecoder().decode(base64UrlToBytes(part))) as T;
  } catch {
    return null;
  }
}

/** Returns the claims if the signature, issuer, audience and expiry all check out; otherwise null. */
export async function verifyJwt(
  token: string,
  expect: { jwksUrl: string; iss: string; aud: string },
): Promise<JwtClaims | null> {
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) return null;
  const header = decodeJson<{ alg?: string; kid?: string }>(h);
  const claims = decodeJson<JwtClaims>(p);
  if (!header || !claims) return null;

  const alg = header.alg === "RS256" || header.alg === "ES256" ? ALGS[header.alg] : null;
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!alg || claims.iss !== expect.iss || !audiences.includes(expect.aud)) return null;
  if (!claims.exp || claims.exp * 1000 < Date.now()) return null;

  const res = await fetch(expect.jwksUrl, { redirect: "error" }).catch(() => null);
  const jwks = res?.ok ? ((await res.json().catch(() => null)) as { keys?: Array<JsonWebKey & { kid?: string }> } | null) : null;
  const jwk = jwks?.keys?.find((k) => !header.kid || k.kid === header.kid);
  if (!jwk) return null;

  try {
    const key = await crypto.subtle.importKey("jwk", jwk, alg.importAlg, false, ["verify"]);
    const ok = await crypto.subtle.verify(alg.verifyAlg, key, base64UrlToBytes(s), new TextEncoder().encode(`${h}.${p}`));
    return ok ? claims : null;
  } catch {
    return null;
  }
}
