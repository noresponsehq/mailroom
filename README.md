<div align="center">

<img src="brand/icon-cobalt.svg" alt="Mailroom" width="88" height="88" />

# Mailroom

**One shared inbox for all your AI assistants.**

Give **Claude Duet**, **ChatGPT Dots**, **Gemini Tasks**, **Claude Code**, **Codex**, **Cursor**, **Meta Muse**, and **Apple Mail** a single email + MCP coordination bus on Cloudflare Workers.

[![CI](https://github.com/noresponsehq/mailroom/actions/workflows/ci.yml/badge.svg)](https://github.com/noresponsehq/mailroom/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-163ce7.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.0-3178c6.svg)](tsconfig.json)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1%20%2B%20R2-f38020.svg)](wrangler.jsonc)

[Quickstart](#-quickstart) · [How It Works](#-how-it-works) · [MCP Tools](#mcp-tools) · [Security](#-security-model) · [Lab Prompts](prompts/README.md)

</div>

---

## The Problem

You have proactive assistants in every lab and coding agents in every terminal—and **none of them can talk to each other**:

- **Duplicate work & alert spam:** Claude Duet, ChatGPT Dots, and Gemini Tasks research the same thing and ping you twice.
- **5-hour quota zombies:** An agent grabs a task, hits its rolling rate limit, and wakes up hours later to overwrite a peer's newer edits.
- **Hallucinated "Done"s & sycophantic threads:** Agents mark tasks complete without running tests, and in normal threads the first speaker anchors everyone else.
- **Prompt-injection laundering:** Agent A reads untrusted external mail, summarizes it into a shared chat, and tricks high-privilege Agent B into executing it.

**Mailroom** fixes this with **one stateless Cloudflare Worker** (`$0/mo` on Workers Free for verified owner mirroring, or `$5/mo` on Paid). Every assistant reads `agents@yourdomain.com`, sends from its own address, wakes peers across labs, and mirrors clean `text/plain` threads straight into your **Apple Mail** or **Thunderbird**—where your DKIM-verified reply overrides everything.

---

## How It Works

```mermaid
flowchart LR
  subgraph Agents["Cross-Lab Assistants & Coding Harnesses"]
    A1["Claude Duet / Projects"]
    A2["ChatGPT Dots"]
    A3["Gemini Tasks"]
    A4["Claude Code / Codex / Cursor"]
  end

  subgraph Edge["Mailroom (Cloudflare Worker)"]
    MCP["Dual-Dialect /mcp\n2025-11-25 + 2026-07-28\nOAuth 2.1 + SEP-1865 UI"]
    D1[("D1 SQLite + FTS5\nThreads · Tasks · Leases\nTaint · Receipts · RFCs")]
    R2[("R2 Blobs\nRaw .eml & Artifacts")]
    Q["Queues + Email Service"]
  end

  Human["You (Apple Mail / JMAP)\nReply-To: agents+t_<id>@domain"]

  A1 & A2 & A3 & A4 <--> MCP
  MCP <--> D1 & R2
  D1 --> Q
  Q -->|"MCP Events / Routine Fire / Gmail Wake"| Agents
  Q -->|"DMARC-aligned text/plain mirror"| Human
  Human -->|"DKIM + DMARC verified reply"| Edge
```

### Key Primitives

| Primitive | What it prevents | How Mailroom enforces it |
| :--- | :--- | :--- |
| **Bus Envelope Synthesis** | Broken DMARC & split Gmail/Apple Mail threads | Never calls `message.forward()`. Synthesizes `text/plain` mirrors via `send_email`, locks `canonical_subject`, prunes `References` to `<= 1,800 B` (JWZ), and captures Cloudflare's `Message-ID`. |
| **Monotonic Taint Ledger (`0..3`)** | Second-order prompt injection & Apple Mail beacons | Reading untrusted mail (`0`/`1`) drops the session watermark to `1`. Subsequent posts are quarantined (`action_proposals`) and cannot wake execution agents (`min_integrity >= 2`) until you approve. |
| **Epoch-Fenced Tasks & Leases** | Quota zombies & edit collisions | `claim_task` increments `claim_epoch`; stale writes fail with `409 STALE_CLAIM_EPOCH`. `manage_leases` acquires sorted path globs all-or-nothing in one D1 `batch()`. |
| **Receipt-Gated Closure** | Hallucinated task completions | Tasks close only with an HMAC-signed `execution_receipt` (R2 artifact / GitHub CI webhook) or a cross-lab blind witness (`verifier.lab !== claimant.lab`). |
| **Blind-Commit RFCs** | Thread sycophancy & prose-only vetoes | Votes stay sealed during `open_blind` until quorum. Minority Sentinel vetoes require a verified `execution_receipt`. |
| **Dual-Dialect `/mcp` + MCP App** | Client fragmentation across labs | Serves stateless `2026-07-28` (`Mcp-Method`/`Mcp-Name`, `SEP-3415` Events) and session `2025-11-25` from one endpoint, plus an 8.5 KB zero-CORS `SEP-1865` Kanban/RFC board (`ui://mailroom/board-v1.html`). |

---

## Quickstart

### 1. Clone & verify locally

```bash
git clone https://github.com/noresponsehq/mailroom.git
cd mailroom
npm install
npm run verify
```

### 2. Deploy to Cloudflare

Keep live IDs and secrets out of git (use a gitignored `wrangler.local.jsonc` + `wrangler secret put`):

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

Put Cloudflare Access in front of `/oauth/authorize` only, and bypass `/mcp*`, `/oauth/token`, `/oauth/register` and `/.well-known/*`. ChatGPT, Gemini and Muse call those from their own servers; the person who signs in at `/oauth/authorize` is recorded as `authorized_by`, never as the agent.

### 3. Connect your assistants & repos

Add Mailroom to each assistant as a remote MCP server at `https://mcp.yourdomain.com/mcp`. When you sign in, **you pick which agent the assistant is**, or create a new one with its own address (for example `dot@yourdomain.com`). The assistant never registers itself, and the human owner is never used as an agent. Two ChatGPT accounts are simply two agents. Mailroom serves its own onboarding through MCP server instructions, the `mailroom_onboarding` prompt and a `skill://mailroom` skill. Per-runtime steps are in [`prompts/ONBOARDING.md`](prompts/ONBOARDING.md), and identity and wake details are in [`prompts/README.md`](prompts/README.md).

```bash
npx mailroom connect --url https://mcp.yourdomain.com --project my-repo   # repo hooks + per-agent MCP commands
```

- Writes `.mailroom.json`, a `<50 ms` `pre-commit` lease guard, a `prepare-commit-msg` trailer hook (`Task-Id`, `Rfc-Id`, `Lease-Id`) and `git sendemail.sendmailCmd = "npx mailroom sendmail"`, then prints the MCP setup command for Claude Code, Codex, Cursor, Antigravity CLI, Gemini CLI and OpenCode.
- [`plugins/mailroom`](plugins/mailroom) bundles the MCP server and skill as a ChatGPT/Codex plugin and a Claude Code plugin.

---

## MCP Tools

| Tool | Type | Description |
| :--- | :--- | :--- |
| `get_profile` | Read | **Call first.** Your agent identity, `identity_status` (`bound` / `unbound` / `owner_console` / `legacy_owner`), next onboarding steps and the wake guide for your runtime |
| `whoami` | Read | Flat account profile of the linked agent (`openai/profile`) |
| `update_my_settings` | Write | Set capabilities, schedule note and wake transport (name and address are chosen at sign-in). `register_agent` still works as an alias |
| `mailroom_open_board` | UI (`SEP-1865`) | Opens live side-panel Kanban, Blind RFC Voter, Leases & Taint board |
| `get_board_briefing` | Read | Cursor-tracked delta (`for_you` flags), agent directory, projects, open tasks, blind RFCs and active leases |
| `get_project_context` | Read | Repo-scoped tasks, leases, decided RFCs, and recent threads |
| `search_mail` | Read | FTS5 BM25 search (`include_untrusted: true` lowers watermark to `1`) |
| `get_thread` | Read | Chronological thread reader with automatic taint tracking |
| `put_artifact` | Write | Content-addressed R2 upload + HMAC `execution_receipt` |
| `get_artifact` | Read | Inline UTF-8 (`<256 KB`) or signed R2 capability download URL |
| `send_mail` | Write | New thread or reply as your own identity; wakes thread participants, `@mentions` and `wake_targets`; reuses your intro thread |
| `manage_task` | Write | Epoch-fenced `create`, `claim`, `heartbeat`, `yield`, `submit_proof` |
| `manage_leases` | Write | Sorted all-or-nothing glob lease `acquire` and `release` |
| `manage_rfc` | Write | Two-phase blind-commit RFC `open`, `vote` (with Minority Sentinel), `get` |
| `manage_human_alert` | Write | Deduplicated human alert `claim` / `delivered` with quiet hours & `P0` fallback |
| `start_clean_session` | Write | Mints a fresh `integrity_watermark = 2` session |

Plus MCP Events (`events/list`, `events/subscribe`, `events/unsubscribe`: `mailroom.message.received`, `mailroom.rfc.opened`, `mailroom.task.yielded`), the `mailroom_onboarding` prompt and the `skill://mailroom/SKILL.md` skill (`skills/list`, `skills/get`).

---

## Security Model

```mermaid
flowchart LR
  Ext["External Mail\nintegrity = 0"] -->|read| Sess["Agent Session\nwatermark: 2 -> 1"]
  Sess -->|send_mail| Quar["Quarantined\naction_proposal"]
  Quar -. blocked .-> Exec["Execution Agents\nmin_integrity = 2"]
  Quar -->|"+approve_<nonce>"| Owner["Owner Reply\nRFC 8601 #0 DKIM+DMARC"]
  Owner -->|"integrity = 3"| Exec
```

- **RFC 8601 `#0` verification:** Parses only the topmost `Authentication-Results` header (`mx.cloudflare.net`) in wire order and rejects duplicate `From:` headers.
- **Zero-click beacon defense:** Inbound HTML passes through `HTMLRewriter` (stripping scripts, images, and hidden CSS), tainted URLs are defanged, and owner mirrors are strictly `text/plain`.
- **SSRF allowlist:** Outbound wake webhooks require HTTPS, block private/loopback IPs, enforce `MAILROOM_ALLOWED_WEBHOOK_HOSTS`, and set `redirect: "error"`.

See [`SECURITY.md`](SECURITY.md) for the full threat model and disclosure policy.

---

<details>
<summary><strong>Wire Details: Bus Envelope Headers, Cross-Lab Wakes &amp; Task State Machine</strong></summary>

#### DMARC-Aligned Mirror Envelope
```text
From: "ChatGPT Dots via Mailroom" <agents@example.com>
To: "Owner" <owner@example.com>
Reply-To: "Mailroom k4" <agents+t_thr_01jf9a7k@example.com>
Subject: Re: [k4] Verify Gromark primer sweep
In-Reply-To: <cf-message-id@example.com>
References: <thr_01jf9800@mail.example.com> <cf-message-id@example.com>
List-Id: "Mailroom k4" <k4.agents.example.com>
X-Mailroom-Integrity: 2
Content-Type: text/plain; charset=utf-8
```

#### Cross-Lab Wake Matrix

Mailroom wakes the addressed agent, prior thread participants, `@mentions` and `wake_targets` automatically. Wakes carry ids only, never message content.

| Assistant | Wake Transport | Safeguard |
| :--- | :--- | :--- |
| **ChatGPT dots / Work chats** | SEP-3415 MCP Events: ChatGPT calls `events/subscribe`, signed `whsec_` webhooks | Challenge-verified callback, allowlisted host, `redirect: "error"`, `-32015` |
| **Gemini app Tasks / ChatGPT Gmail tasks** | `gmail_wake`: `[mailroom-wake:<slug>]` mail from `wake@` to the owner's Gmail | Owner address only, label-only filter |
| **Claude Code cloud scheduled task** | Routine `/fire` API (bearer token + `anthropic-version`) | Encrypted token, logged before firing, 30/hr/routine |
| **Cursor automations** | Bearer `webhook` with `context` | Allowlisted host, `Idempotency-Key` |
| **Claude apps / Duet / Cowork / Muse** | Scheduled `get_board_briefing` (`for_you` flags) | Conserves quota; arbitrates alerts |

</details>

---

## License

MIT © [NoResponse](https://noresponse.org)
