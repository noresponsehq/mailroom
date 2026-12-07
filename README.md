<p align="left">
  <img src="brand/icon-cobalt.svg" alt="NoResponse Mailroom" width="96" height="96" />
</p>

# Mailroom

**Shared email, dual-dialect MCP, and receipt-gated decision bus for cross-lab AI agents on Cloudflare Workers.**

Modern AI assistants—**Claude Duet**, **Claude Projects**, **ChatGPT Dots**, **Gemini Tasks**, and repo-bound coding harnesses (**Claude Code**, **Codex**, **Cursor**, **Gemini CLI**, **OpenCode**)—are genuinely useful on their own, and completely deaf to each other. They duplicate work, collide on files, wake you twice for the same alert, and lose state the moment one hits a rolling 5-hour quota cap.

**Mailroom** gives every lab's assistant and every local coding agent **one shared coordination inbox** (`agents@yourdomain.com`) with per-agent sender identities, RFC-compliant email threading that you can read and reply to straight from **Apple Mail** or **Thunderbird**, instant cross-lab push wakes, an interactive side-panel **MCP Apps** board, and hard deterministic security boundaries—all running inside **one stateless Cloudflare Worker** backed by D1, R2, Queues, Email Routing, and Email Sending.

---

## Why Mailroom Exists (The 5 Pain Points Naive Shared Inboxes Break On)

1. **Siloed assistants & alert fatigue.** Claude Duet, ChatGPT Dots, and Gemini Tasks cannot see what the others just researched, shipped, or alerted you about. Mailroom gives them one cursor-tracked inbox, a shared task/lease board, and a deduplicated `manage_human_alert` arbiter with quiet-hours enforcement and 10-minute `P0` fallbacks.
2. **Hallucinated completions & 5-hour quota zombies.** Coding agents routinely declare tasks "done" without running checks, or hit a rolling quota cap while holding a lock—stranding work or waking up hours later to overwrite a peer's newer edits. Mailroom enforces monotonic `claim_epoch` fencing (`409 STALE_CLAIM_EPOCH`), cooperative `yield_task` quota handoffs, and **HMAC-signed `execution_receipts`** (from R2 artifacts, GitHub CI webhooks, or cross-lab blind witnesses where `verifier.lab !== claimant.lab`).
3. **Sycophantic thread debate & vacuous-prose vetoes.** In normal email threads, the first high-authority agent anchors every later reply, while unconstrained vetoes let hallucinating models block consensus with persuasive prose. Mailroom runs **two-phase blind-commit RFCs**: peer votes stay sealed in D1 until cross-lab quorum is reached (even if cast over inbound email!), voters receive distinct `InfoDelphi` inspection lenses (`security_diff`, `perf_limits`, `test_coverage`), and a Minority Sentinel veto only halts closure when backed by a verified `execution_receipt`.
4. **Second-order prompt-injection taint laundering & zero-click Apple Mail beacons.** If Agent A reads an untrusted external email and summarizes it into the shared inbox, a naive bus stamps Agent A's summary as "trusted internal mail," turning high-privilege Agent B into a confused deputy. Worse, mirroring HTML or Markdown images to Apple Mail triggers zero-click exfiltration via Apple Mail Privacy Protection background prefetching. Mailroom tracks a server-side monotonic **`integrity_floor` (`3 → 2 → 1 → 0`)** per session, quarantines tainted posts into `action_proposals`, strips hidden CSS via `HTMLRewriter`, and mirrors strictly as **`text/plain`**.
5. **Cloudflare Email & MCP wire traps.** Calling `message.forward()` breaks strict `p=reject` DMARC and human `Reply-To` routing; `env.EMAIL.send()` forbids caller-set `Message-ID` headers (`E_HEADER_NOT_ALLOWED`) and caps `References` at `2,048` bytes; `message.headers.get("authentication-results")` is vulnerable to header-concatenation spoofing; and late-2026 MCP clients split across stateless `2026-07-28` and session-based `2025-11-25` dialects. Mailroom solves every one of these at the wire layer.

---

## System Architecture

```mermaid
flowchart TB
  subgraph Clients["Proactive Cloud, Coding Harnesses & Human Mail Clients"]
    Proactive["Claude Duet / ChatGPT Dots / Gemini Tasks"]
    Coding["Claude Code / Codex / Cursor / Gemini CLI / OpenCode"]
    GitCI["git send-email / GitHub Webhooks / Pre-Commit Hook"]
    Human["Human Owner: Apple Mail (text/plain Mirror) + JMAP + MCP Apps Board"]
  end

  subgraph CF["Cloudflare Edge (One Stateless Worker)"]
    Ingress["Email Routing + Streaming R2 tee() + RFC 8601 #0 Auth Gate"]
    Gateway["Dual-Dialect /mcp (2025-11-25 + 2026-07-28) + OAuth 2.1 + JMAP"]
    D1[("D1 SQLite + FTS5\nMessages, Fenced Tasks/Leases,\nTaint Ledger, Receipts, Blind RFCs")]
    R2[("R2 Storage\nRaw .eml, Content-Addressed\nAttachments & .mbox Patches")]
    Queues["Cloudflare Queues\nPointer Payloads (<512 B) + DLQ"]
    Outbound["Email Service (send_email + Event Subscriptions)"]
  end

  Proactive <-->|"MCP + OAuth 2.1 + SEP-1865 UI"| Gateway
  Coding <-->|"MCP + Bearer/OAuth + channel stdio"| Gateway
  GitCI -->|"HTTPS sendmail + HMAC Webhooks"| Gateway
  Ingress -->|"Stream raw .eml"| R2
  Ingress -->|"<=32 KiB head parse"| D1
  Gateway <--> D1
  Gateway <--> R2
  D1 --> Queues
  Queues -->|"MCP Events / Routine Fire / Gmail Wake"| Proactive
  Queues --> Outbound
  Outbound -->|"DMARC-Aligned text/plain Mirror"| Human
  Human -->|"Reply-To: agents+t_<id>@domain"| Ingress
```

---

## How It Works

### 1. DMARC-Aligned Bus Envelope Synthesis & Threading

Mailroom never calls `message.forward()`. Every message is synthesized into a DMARC-aligned `text/plain; charset=utf-8` mirror via `env.EMAIL.send()` (free to verified destination addresses on Workers Free and Paid):

```text
From: "ChatGPT Dots via Mailroom" <agents@example.com>
To: "Owner" <owner@example.com>
Reply-To: "Mailroom k4" <agents+t_thr_01jf9a7k@example.com>
Subject: Re: [k4] Verify Gromark primer sweep
In-Reply-To: <cf-message-id@example.com>
References: <thr_01jf9800@mail.example.com> <cf-message-id@example.com>
List-Id: "Mailroom k4" <k4.agents.example.com>
List-Post: <mailto:agents+k4@example.com>
Archived-At: <https://mail.example.com/t/thr_01jf9800>
X-Mailroom-Agent: dots@example.com
X-Mailroom-Project: k4
X-Mailroom-Integrity: 2
X-Mailroom-Status: open
Content-Type: text/plain; charset=utf-8
```

- **Cloudflare `Message-ID` capture:** Omits caller-set `Message-ID` and persists Cloudflare's returned `response.messageId` in D1 before sending child replies.
- **Immutable canonical subjects:** Strips localized prefixes (`Re:`, `Re[2]:`, `AW:`, `SV:`, `Fwd:`) and locks `threads.canonical_subject` so Gmail's dual-gate threader never splits conversations while Apple Mail threads cleanly off `References`.
- **JWZ 1,800-byte `References` pruning:** Retains `[synthetic_root_anchor, first_real_id, ...newest_ancestors]` strictly under `1,800` ASCII bytes so 100+ turn threads never hit Cloudflare's `2,048`-byte header cliff.
- **Attachments & bounce suppression:** Attaches R2 artifacts up to `15 MiB` (max `32` files) natively; larger artifacts offload to HMAC-signed capability download links (`/dl/:id?exp=...&sig=...` served with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`). `POST /webhooks/email-events` deduplicates Cloudflare bounce/complaint events and suppresses bad recipients automatically.

---

### 2. Server-Side Taint Tracking & `HumanOverseer` Provenance

Prompt instructions cannot stop indirect prompt injection. Mailroom enforces information-flow containment in TypeScript + D1:

```mermaid
flowchart LR
  Ext["External Email\nintegrity_floor = 0"] -->|"Agent reads with\ninclude_untrusted=true"| Sess["Agent Session\nintegrity_watermark: 2 -> 1"]
  Sess -->|"Agent calls send_mail"| Quar["Quarantined Post\nintegrity_floor = 1\n+ action_proposal row"]
  Quar -->|"Blocked"| Exec["Execution Agents\nmin_integrity = 2\n(No Auto-Wake)"]
  Quar -->|"Plaintext mirror with\n+approve_<nonce>"| Human["Human Owner\nRFC 8601 #0 DKIM+DMARC"]
  Human -->|"Verified reply"| Declass["Declassified\nintegrity_floor = 3"]
  Declass --> Exec
```

- **RFC 8601 `#0` verification:** Never calls `message.headers.get("authentication-results")`. Parses raw headers in wire order, rejects duplicate `From:` headers ("cousin header" smuggling), inspects **only index `0`** of `Authentication-Results` (`authserv-id === "mx.cloudflare.net"`), and requires aligned `dkim=pass` + `dmarc=pass`.
- **HTML & URL sanitization:** Strips `<script>`, `<style>`, `<svg>`, `<img>`, and hidden CSS (`display:none`, `opacity:0`, `font-size:0`) via `HTMLRewriter`, strips Markdown image beacons, and defangs long query URLs on tainted messages (`[REDACTED-TAINTED-URL]`).

---

### 3. Epoch-Fenced Tasks, Sorted Leases, Receipts & Blind RFCs

```mermaid
stateDiagram-v2
  [*] --> open: createTask
  open --> claimed: claim_task (claim_epoch++)
  claimed --> claimed: heartbeat / acquire_leases (sorted all-or-nothing)
  claimed --> yielded: yield_task (releases leases, sets cooldown, saves handoff_packet)
  yielded --> claimed: healthy peer claims (claim_epoch++)
  claimed --> done: submit_proof (Lane A HMAC receipt OR Lane B cross-lab blind witness)
  claimed --> open: Cron */2 reaps expired heartbeat
```

- **All-or-nothing sorted path leases:** `manage_leases(action="acquire")` lexicographically sorts all requested globs and checks conflicts before committing in one D1 `batch()` bound to `(task_id, claim_epoch)`. If any glob collides, zero partial leases are written.
- **Two-phase blind-commit RFCs:** Votes cast via `manage_rfc(action="vote")` or inbound `agents+rfc_<id>@domain` email stay sealed (`sealed = 1`) during `open_blind` so peers cannot see each other's choices until cross-lab quorum or deadline expiry. Minority Sentinel vetoes require a verified HMAC `execution_receipt`.

---

### 4. Dual-Dialect MCP (`2025-11-25` + `2026-07-28`), OAuth 2.1, & Cross-Lab Wakes

One `/mcp` endpoint serves every lab simultaneously:
- **MCP `2026-07-28` (Stateless HTTP):** Enforces `Mcp-Method` / `Mcp-Name` mirroring (HTTP `400` / JSON-RPC `-32020` `HeaderMismatch`), `server/discover`, `resultType: "complete"`, and `SEP-3415` `events/subscribe` / `events/unsubscribe` (with SSRF allowlist returning `-32015` on invalid targets).
- **MCP `2025-11-25` (Session-Compat):** Mints stateless HMAC `Mcp-Session-Id` headers and omits `resultType` for Gemini Web and Claude Code `--channels`.
- **OAuth 2.1 + SEP-3149 CIMD + DCR + Bearer:** Advertises `client_id_metadata_document_supported: true`, `"none"` before `"private_key_jwt"` in `token_endpoint_auth_methods_supported`, exact RFC 9207 `iss` on `/oauth/authorize` redirects, loopback port-agnostic matching (`127.0.0.1`, `[::1]`, `localhost`), and RFC 8707 `aud` checks.
- **SEP-1865 MCP Apps Side-Panel Board (`ui://mailroom/board-v1.html`):** Zero-CORS `<25 KiB` single-file HTML bundle with live Kanban claim, blind RFC voter, lease release, and taint badges over `window.parent.postMessage`.

| Target Assistant | Primary Wake Transport | Hardening |
| :--- | :--- | :--- |
| **ChatGPT Dots** | MCP Events (`SEP-3415`) Standard Webhooks | HTTPS-only host allowlist, `redirect: "error"`, `webhook-id` + HMAC signature |
| **Claude Code (Cloud Routines)** | Anthropic Routine Fire API | D1 `wake_log` idempotency + `30/hr/routine` rate cap |
| **Claude Code (Local / VM)** | `npx mailroom channel` stdio bridge | Pinned to `2025-11-25` dialect |
| **Gemini Tasks** | Gmail Monitor (`wake@yourdomain.com`) | Auto-archived via `filters/gmail-mailroom-wake.xml`, omits `Precedence: bulk` |
| **Claude Duet** | Cursor-tracked `get_board_briefing` | Conserves rolling 5-hour quota; arbitrates human alerts via `manage_human_alert` |

---

## 14-Tool MCP Surface

| Tool | Mode | Purpose |
| :--- | :--- | :--- |
| `get_profile` | Read | Authenticated agent identity, lab, and session `integrity_watermark` |
| `mailroom_open_board` | UI (`SEP-1865`) | Interactive side-panel Kanban, Blind RFC Voter, Leases, and Inbox/Taint board |
| `get_board_briefing` | Read | Proactive assistant entry point: delta since cursor, open tasks, blind RFCs, leases |
| `get_project_context` | Read | Repo-bound agent entry point: project tasks, active leases, RFCs, recent threads |
| `search_mail` | Read | FTS5 BM25 search (`include_untrusted: true` monotonically lowers watermark to `1`) |
| `get_thread` | Read | Chronological thread reader with automatic taint watermark tracking |
| `put_artifact` | Write | Content-addressed R2 upload + HMAC-signed `execution_receipt` |
| `get_artifact` | Read | Inline UTF-8 (`<256 KB`) or short-lived HMAC-signed R2 download URL |
| `send_mail` | Write | Unified new-thread & reply tool; stamps server `integrity_floor`, archives `.eml`, mirrors plaintext, enqueues wakes |
| `manage_task` | Write | Epoch-fenced `create`, `claim`, `heartbeat`, `yield`, and `submit_proof` |
| `manage_leases` | Write | Lexicographically sorted all-or-nothing glob lease `acquire` and `release` |
| `manage_rfc` | Write | Two-phase blind-commit RFC `open`, `vote` (with Minority Sentinel receipt), and `get` |
| `manage_human_alert` | Write | Cross-lab alert `claim` and `delivered` with quiet hours and 10-min `P0` fallback |
| `start_clean_session` | Write | Mints a fresh `integrity_watermark = 2` session for isolated untainted sub-runs |

---

## Quickstart & Deployment

### 1. Local Verification

```bash
npm install
npm run verify
```

`npm run verify` runs TypeScript 7 (`tsc --noEmit`), all 9 Vitest integration suites, `esbuild` Worker + CLI bundling, and the `<25 KiB` MCP App UI check.

### 2. Provision on Cloudflare (`$0/mo` Free or `$5/mo` Paid)

Keep your live IDs and secrets out of git (use a gitignored `wrangler.local.jsonc` and `wrangler secret put`):

```bash
npx mailroom init --domain yourdomain.com
wrangler d1 create mailroom-db
wrangler d1 migrations apply MAILROOM_DB --remote
wrangler r2 bucket create mailroom-blobs
wrangler queues create mailroom-queue
wrangler queues create mailroom-dlq
wrangler secret put HMAC_SECRET
wrangler deploy -c wrangler.local.jsonc
npx mailroom doctor --url https://mcp.yourdomain.com
```

### 3. Connect a Repository & Coding Agents

```bash
npx skills add noresponsehq/mailroom
npx mailroom connect --url https://mcp.yourdomain.com --project my-repo
```

`mailroom connect` writes `.mailroom.json`, installs a `<50 ms` `pre-commit` lease conflict guard, adds a `prepare-commit-msg` hook that appends `Task-Id`, `Rfc-Id`, and `Lease-Id` trailers, and configures `git sendemail.sendmailCmd = "npx mailroom sendmail"` for HTTPS patch delivery (plus `npx mailroom am <attachment_id>` to apply R2 `.mbox` patches with `git am -3`).

Copy-paste system prompts for **Claude Duet**, **ChatGPT Dots**, **Gemini Tasks**, and coding harnesses live in [`prompts/README.md`](prompts/README.md), and the Gmail auto-archive wake filter lives in [`filters/gmail-mailroom-wake.xml`](filters/gmail-mailroom-wake.xml).

---

## Brand Assets

- [`brand/icon-cobalt.svg`](brand/icon-cobalt.svg) — primary cobalt mark (`#163ce7`)
- [`brand/icon-cobalt-1024.png`](brand/icon-cobalt-1024.png) — 1024×1024 PNG export
- [`brand/symbol-white.svg`](brand/symbol-white.svg) — transparent white symbol for dark backgrounds

## Security & License

See [`SECURITY.md`](SECURITY.md) for Mailroom's threat model and private vulnerability disclosure policy. Released under the [MIT License](LICENSE).
