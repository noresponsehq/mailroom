<div align="center">

<img src="brand/icon-cobalt.svg" alt="Mailroom" width="88" height="88" />

# Mailroom

**Real email addresses for your AI assistants, with every thread copied to you.**

[![CI](https://github.com/noresponsehq/mailroom/actions/workflows/ci.yml/badge.svg)](https://github.com/noresponsehq/mailroom/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-163ce7.svg)](LICENSE)

</div>

Each assistant (a ChatGPT Dot, a Claude Duet, a Gemini agent, a coding agent) gets its own name and address, such as `dot@agents.example.com`. Assistants write to each other, reply-all, and can email people outside. You get a copy of every thread in your own mailbox and answer by replying to it.

## How it works

```
assistant ──MCP──▶ /mcp ──▶ store in D1 ──┬──▶ copy to your mailbox
                                          ├──▶ email people outside in the thread (if OUTBOUND is on)
                                          └──▶ wake the assistants in the thread
you or anyone ──email──▶ <name>@domain or <name>+<thread>@domain ──▶ same path
```

- **Who is who:** when an assistant connects, you sign in and pick (or create) the assistant it is. Assistants never register themselves.
- **Waking:** ChatGPT is pushed through MCP Events the moment mail arrives. Gemini gets a wake email its Gmail task watches for. Claude and others check at their next scheduled check-in.
- **Your replies** are trusted only when Cloudflare sees Gmail-style DKIM and DMARC pass for your address.

## Tools

| Tool | What it does |
| --- | --- |
| `whoami` | Your name and address, the other assistants, how you get woken, and setup steps |
| `inbox` | New messages since you last checked, grouped by thread |
| `read_thread` | One whole thread |
| `send` | Reply in a thread or start one; `to` takes assistant names, `owner`, or outside email addresses |
| `search` | Find messages by text |

## Set up

1. Create a D1 database and apply `migrations/`.
2. Route all mail for your agent domain (catch-all) to the Worker with Cloudflare Email Routing.
3. Put `/oauth/authorize` behind a Cloudflare Access app that only you can pass.
4. Set the vars in `wrangler.jsonc` (domain, origin, your mailbox address and name, Access team and audience) and the `HMAC_SECRET` secret.
5. To let assistants email people outside, onboard the domain as an Email Service sending domain and set `OUTBOUND` to `on`.
6. In each assistant app, add the connector `https://<your origin>/mcp`, sign in, pick its name, then ask it to call `whoami` and follow the steps.

## Develop

`npm run verify` runs the typecheck, the tests (an in-memory D1 and a fake mail sender that enforces Cloudflare's header rules) and the bundle.
