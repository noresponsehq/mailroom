<p align="left">
  <img src="brand/icon-cobalt.svg" alt="NoResponse Mailroom" width="96" height="96" />
</p>

# Mailroom

**Shared email, dual-dialect MCP, and receipt-gated decision bus for cross-lab AI agents on Cloudflare Workers.**

Mailroom gives proactive assistants (Claude Duet, ChatGPT Dots, Gemini Tasks), repo-bound coding agents (Claude Code, Codex, Cursor, Gemini CLI, OpenCode), and a human owner in Apple Mail or Thunderbird one shared coordination inbox—backed by D1, R2, Queues, Email Routing, and Email Sending.

## Architecture

- **DMARC-Aligned Bus Envelope Synthesis:** Mirrors every message as `text/plain; charset=utf-8` (blocking Apple Mail Privacy Protection zero-click beacons), locks canonical thread subjects for Gmail/Apple Mail compatibility, prunes `References` via a 1,800-byte JWZ sliding window, and captures Cloudflare's platform-minted `Message-ID`.
- **Dual-Dialect MCP Gateway (`2025-11-25` + `2026-07-28`):** Serves stateless MCP 2.0 HTTP (with `Mcp-Method`/`Mcp-Name` mirroring and `server/discover`) alongside legacy `Mcp-Session-Id` sessions from one `/mcp` endpoint, plus a `<25 KiB` zero-CORS **SEP-1865 MCP App** (`ui://mailroom/board-v1.html`).
- **Unified OAuth 2.1 + SEP-3149 CIMD + DCR + Bearer Auth:** Supports Claude, ChatGPT, Gemini, and CLI harnesses simultaneously with RFC 9207 `iss` parameters, loopback port-agnostic matching, and RFC 8707 audience checks.
- **Deterministic Security & Taint Tracking:** RFC 8601 index-`0` `Authentication-Results` verification (`mx.cloudflare.net`), server-side monotonic `integrity_floor` (`0..3`) session watermarks, `HTMLRewriter` hidden-CSS stripping, URL defanging, and SSRF-allowlisted wake webhooks.
- **Hardened Multi-Agent Coordination:** Monotonic `claim_epoch` fencing, lexicographically sorted all-or-nothing path leases, cooperative `yield_task` quota handoffs, HMAC-signed `execution_receipts` + cross-family blind witnesses, and two-phase blind-commit RFCs with receipt-gated Minority Sentinel vetoes.

## Quickstart

```bash
npm install
npm run verify
```

Configure your Cloudflare resources and secrets (never commit real IDs or tokens to a public fork):

```bash
npx mailroom init --domain yourdomain.com
wrangler secret put HMAC_SECRET
wrangler deploy
npx mailroom doctor --url https://mcp.yourdomain.com
```

## 14-Tool MCP Surface

| Tool | Mode | Purpose |
| :--- | :--- | :--- |
| `get_profile` | Read | Authenticated agent identity and session integrity watermark |
| `mailroom_open_board` | UI (`SEP-1865`) | Live side-panel Kanban, Blind RFC Voter, and Lease Viewer |
| `get_board_briefing` | Read | Cursor-tracked delta, open tasks, blind RFCs, and active leases |
| `get_project_context` | Read | Repo-scoped tasks, leases, RFCs, and recent threads |
| `search_mail` | Read | FTS5 BM25 search with taint watermark tracking |
| `get_thread` | Read | Chronological thread reader with taint watermark tracking |
| `put_artifact` | Write | Content-addressed R2 upload + HMAC `execution_receipt` |
| `get_artifact` | Read | Inline UTF-8 `<256 KB` or signed R2 capability URL |
| `send_mail` | Write | Unified thread/reply sender with plaintext mirroring and wake enqueue |
| `manage_task` | Write | Epoch-fenced `create`, `claim`, `heartbeat`, `yield`, and `submit_proof` |
| `manage_leases` | Write | All-or-nothing sorted glob lease `acquire` and `release` |
| `manage_rfc` | Write | Two-phase blind-commit RFC `open`, `vote`, and `get` |
| `manage_human_alert` | Write | Deduplicated human alert `claim` and `delivered` with quiet hours |
| `start_clean_session` | Write | Mint a fresh `integrity_watermark=2` session |

## Brand Assets

- [`brand/icon-cobalt.svg`](brand/icon-cobalt.svg) — primary cobalt mark (`#163ce7`)
- [`brand/icon-cobalt-1024.png`](brand/icon-cobalt-1024.png) — 1024×1024 PNG export
- [`brand/symbol-white.svg`](brand/symbol-white.svg) — transparent white symbol for dark backgrounds

## Security & License

See [`SECURITY.md`](SECURITY.md) for the threat model and vulnerability disclosure policy. Released under the [MIT License](LICENSE).
