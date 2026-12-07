import { base64UrlToBytes, sha256Hex, timingSafeEqual } from "../security/crypto.js";
import { defaultFetch, safeFetchNoRedirect, type FetchLike } from "../security/safe-fetch.js";

const PRIVATE_IP_RE = /^(?:127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|::1|fc|fd|fe80)/i;

export interface CimdDocument {
  client_id: string;
  client_name?: string;
  redirect_uris: string[];
  token_endpoint_auth_method?: string;
  jwks_uri?: string;
  jwks?: { keys: JsonWebKey[] };
}

export async function fetchCimdDocument(
  clientId: string,
  fetcher: FetchLike = defaultFetch,
): Promise<CimdDocument | null> {
  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || PRIVATE_IP_RE.test(host)) return null;

  const fetched = await safeFetchNoRedirect(
    parsed.toString(),
    { method: "GET", headers: { Accept: "application/json" } },
    fetcher,
  );
  if (!fetched.ok || !fetched.response.ok) return null;

  const doc = (await fetched.response.json().catch(() => null)) as CimdDocument | null;
  if (!doc || doc.client_id !== clientId || !Array.isArray(doc.redirect_uris)) return null;
  return doc;
}

export async function verifyClientAssertionJwt(params: {
  assertion: string;
  expectedClientId: string;
  expectedAudience: string;
  jwks: { keys: Array<JsonWebKey & { kid?: string; alg?: string }> };
  nowSec?: number;
}): Promise<{ valid: boolean; reason?: string }> {
  const parts = params.assertion.split(".");
  if (parts.length !== 3) return { valid: false, reason: "malformed_jwt" };
  const [hdrB64, payB64, sigB64] = parts as [string, string, string];

  let header: { alg?: string; kid?: string };
  let payload: { iss?: string; sub?: string; aud?: string | string[]; exp?: number; jti?: string };
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(hdrB64)));
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payB64)));
  } catch {
    return { valid: false, reason: "invalid_jwt_json" };
  }

  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (payload.iss !== params.expectedClientId || payload.sub !== params.expectedClientId) {
    return { valid: false, reason: "iss_sub_mismatch" };
  }
  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audList.includes(params.expectedAudience)) {
    return { valid: false, reason: "aud_mismatch" };
  }
  if (!payload.exp || payload.exp <= now) {
    return { valid: false, reason: "jwt_expired" };
  }

  const alg = header.alg ?? "";
  const jwk =
    (header.kid ? params.jwks.keys.find((k) => k.kid === header.kid) : undefined) ??
    params.jwks.keys[0];
  if (!jwk) return { valid: false, reason: "missing_jwk" };

  let importAlg: SubtleCryptoImportKeyAlgorithm;
  let verifyAlg: Parameters<SubtleCrypto["verify"]>[0];
  if (alg === "RS256") {
    importAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    verifyAlg = "RSASSA-PKCS1-v1_5";
  } else if (alg === "ES256") {
    importAlg = { name: "ECDSA", namedCurve: "P-256" };
    verifyAlg = { name: "ECDSA", hash: "SHA-256" };
  } else {
    return { valid: false, reason: `unsupported_alg_${alg}` };
  }

  try {
    const key = await crypto.subtle.importKey("jwk", jwk, importAlg, false, ["verify"]);
    const signingInput = new TextEncoder().encode(`${hdrB64}.${payB64}`);
    const sigBytes = base64UrlToBytes(sigB64);
    const ok = await crypto.subtle.verify(verifyAlg, key, sigBytes as BufferSource, signingInput as BufferSource);
    return ok ? { valid: true } : { valid: false, reason: "invalid_signature" };
  } catch {
    return { valid: false, reason: "verify_exception" };
  }
}

export async function verifyClientSecret(
  providedSecret: string | null,
  storedHash: string | null,
): Promise<boolean> {
  if (!providedSecret || !storedHash) return false;
  const computed = await sha256Hex(providedSecret);
  return timingSafeEqual(computed, storedHash);
}
