export interface HeaderEntry {
  name: string;
  value: string;
}

export interface HumanOverseerCheck {
  verified: boolean;
  reason: string;
  fromAddress: string | null;
  authServId: string | null;
  dmarcPass: boolean;
  dkimPass: boolean;
  dkimDomain: string | null;
}

export function parseRawHeaders(rawHeaderBlock: string): HeaderEntry[] {
  const normalized = rawHeaderBlock.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const entries: HeaderEntry[] = [];

  for (const line of lines) {
    if (line === "") break;
    if (/^[ \t]/.test(line)) {
      const last = entries[entries.length - 1];
      if (last) {
        last.value += " " + line.trim();
      }
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    entries.push({ name, value });
  }
  return entries;
}

export function extractEmailAddress(headerValue: string): string | null {
  const angle = headerValue.match(/<([^<>\s@]+@[^<>\s@]+)>/);
  if (angle?.[1]) return angle[1].toLowerCase();
  const bare = headerValue.match(/([^\s<>",;@]+@[^\s<>",;@]+)/);
  return bare?.[1] ? bare[1].toLowerCase() : null;
}

export function verifyHumanOverseerRaw(
  rawHeaderBlock: string,
  ownerEmail: string,
  trustedAuthServId = "mx.cloudflare.net",
): HumanOverseerCheck {
  const headers = parseRawHeaders(rawHeaderBlock);
  const fromHeaders = headers.filter((h) => h.name === "from");
  if (fromHeaders.length !== 1) {
    return {
      verified: false,
      reason: fromHeaders.length === 0 ? "missing_from_header" : "multiple_from_headers_smuggling",
      fromAddress: null,
      authServId: null,
      dmarcPass: false,
      dkimPass: false,
      dkimDomain: null,
    };
  }

  const fromAddress = extractEmailAddress(fromHeaders[0]!.value);
  const owner = ownerEmail.toLowerCase();
  if (!fromAddress || fromAddress !== owner) {
    return {
      verified: false,
      reason: "from_not_owner",
      fromAddress,
      authServId: null,
      dmarcPass: false,
      dkimPass: false,
      dkimDomain: null,
    };
  }

  const authResults = headers.filter((h) => h.name === "authentication-results");
  const topAuth = authResults[0]?.value ?? "";
  if (!topAuth) {
    return {
      verified: false,
      reason: "missing_authentication_results",
      fromAddress,
      authServId: null,
      dmarcPass: false,
      dkimPass: false,
      dkimDomain: null,
    };
  }

  const parts = topAuth.split(";").map((p) => p.trim());
  const authServId = parts[0]?.split(/\s+/)[0]?.toLowerCase() ?? null;
  if (authServId !== trustedAuthServId.toLowerCase()) {
    return {
      verified: false,
      reason: "untrusted_authserv_id",
      fromAddress,
      authServId,
      dmarcPass: false,
      dkimPass: false,
      dkimDomain: null,
    };
  }

  const dmarcPart = parts.find((p) => /^dmarc=/i.test(p)) ?? "";
  const dkimPart = parts.find((p) => /^dkim=/i.test(p)) ?? "";
  const dmarcPass = /^dmarc=pass\b/i.test(dmarcPart);
  const dkimPass = /^dkim=pass\b/i.test(dkimPart);
  const dkimDomainMatch = dkimPart.match(/header\.d=([^\s;]+)/i);
  const dkimDomain = dkimDomainMatch?.[1]?.toLowerCase() ?? null;
  const ownerDomain = owner.split("@")[1] ?? "";
  const dkimAligned = dkimDomain === ownerDomain || (dkimDomain !== null && dkimDomain.endsWith("." + ownerDomain));

  if (!dmarcPass || !dkimPass || !dkimAligned) {
    return {
      verified: false,
      reason: !dmarcPass ? "dmarc_not_pass" : !dkimPass ? "dkim_not_pass" : "dkim_unaligned",
      fromAddress,
      authServId,
      dmarcPass,
      dkimPass,
      dkimDomain,
    };
  }

  return {
    verified: true,
    reason: "ok",
    fromAddress,
    authServId,
    dmarcPass,
    dkimPass,
    dkimDomain,
  };
}
