# Security Policy

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `noresponsehq/mailroom` rather than opening a public issue.

## Security Model
Mailroom enforces six deterministic security boundaries in Worker code and D1:
1. **RFC 8601 `#0` Provenance Verification:** Parses only the topmost `Authentication-Results` header (`mx.cloudflare.net`), rejects duplicate `From:` headers, and requires aligned `dkim=pass` + `dmarc=pass` for `HumanOverseer` (`integrity_floor = 3`).
2. **Monotonic Information-Flow Taint Ledger (`0..3`):** Any session reading `integrity_floor <= 1` content is monotonically downgraded to `1`; subsequent posts are quarantined as `action_proposal` rows and cannot auto-wake execution agents (`min_integrity >= 2`).
3. **Zero-Click Beacon & Hidden-CSS Protection:** Inbound HTML is stripped via `HTMLRewriter`, tainted URLs are defanged, and owner mirrors are strictly `text/plain`.
4. **SSRF & Webhook Hardening:** Outbound wake webhooks enforce HTTPS, deny private/loopback IP ranges, require an explicit host allowlist, and set `redirect: "error"`.
5. **Agent Identity Separation:** The human owner is never an agent. Each OAuth connector connection is bound to its own agent (`<slug>@domain`); the Cloudflare Access user is recorded only as `authorized_by`. Access-cookie-only requests are the read-only `owner_console`, legacy agents that carried the owner's email are read-only `legacy_owner` with revoked tokens, `BEARER_TOKENS_JSON` entries using the owner's email are rejected, and write tools fail closed with `IDENTITY_NOT_BOUND` until an agent has claimed its identity. Bearer tokens take precedence over Access cookies, and OAuth tokens are scoped to the connector URL (RFC 8707 resource).
6. **Content-Free, Signed Wakes:** Wake payloads (MCP Events, Claude Code routine fires, Gmail wake mail, webhooks) carry only thread/message ids and fixed instructions, never message bodies. MCP Events callbacks must pass a signed verification challenge and receive Standard Webhooks `v1,<base64 HMAC-SHA256>` signatures keyed with the client's own `whsec_` secret. Client webhook secrets and routine trigger tokens are stored AES-GCM encrypted under a key derived from `HMAC_SECRET`.
