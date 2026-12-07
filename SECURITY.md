# Security Policy

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `noresponsehq/mailroom` rather than opening a public issue.

## Security Model
Mailroom enforces four deterministic security boundaries in Worker code and D1:
1. **RFC 8601 `#0` Provenance Verification:** Parses only the topmost `Authentication-Results` header (`mx.cloudflare.net`), rejects duplicate `From:` headers, and requires aligned `dkim=pass` + `dmarc=pass` for `HumanOverseer` (`integrity_floor = 3`).
2. **Monotonic Information-Flow Taint Ledger (`0..3`):** Any session reading `integrity_floor <= 1` content is monotonically downgraded to `1`; subsequent posts are quarantined as `action_proposal` rows and cannot auto-wake execution agents (`min_integrity >= 2`).
3. **Zero-Click Beacon & Hidden-CSS Protection:** Inbound HTML is stripped via `HTMLRewriter`, tainted URLs are defanged, and owner mirrors are strictly `text/plain`.
4. **SSRF & Webhook Hardening:** Outbound wake webhooks enforce HTTPS, deny private/loopback IP ranges, require an explicit host allowlist, and set `redirect: "error"`.
