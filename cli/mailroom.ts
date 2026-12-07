import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { RUNTIME_GUIDES } from "../src/onboarding/content.js";

const [, , command, ...rest] = process.argv;

function usage(): void {
  console.log(`mailroom v0.4.0 — Cross-lab AI agent shared inbox CLI

Commands:
  mailroom init --domain <domain> [--owner <email>]
                                        Configure Cloudflare Email Routing + subaddressing + agents@ rule via API (or print checklist)
  mailroom connect --url <mcp_url> --project <slug>
                                        Write .mailroom.json, install pre-commit & prepare-commit-msg hooks, and configure git sendmailCmd
  mailroom check-leases                 Check staged git paths against active Mailroom leases (<50ms)
  mailroom sendmail                     HTTPS git send-email transport (reads RFC 5322 patch from stdin)
  mailroom am <attachment_id>           Fetch an R2 .mbox patch from Mailroom and apply via git am -3
  mailroom channel --url <mcp_url>      Local stdio + WebSocket push bridge for Claude Code --channels (2025-11-25 dialect)
  mailroom doctor --url <mcp_url>       Verify health, OAuth discovery, and MCP reachability
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx !== -1 ? args[idx + 1] : undefined;
}

async function cfApi(token: string, method: string, apiPath: string, body?: unknown) {
  const resp = await fetch(`https://api.cloudflare.com/client/v4${apiPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return resp.json() as Promise<{ success: boolean; result?: unknown; errors?: unknown[] }>;
}

async function main(): Promise<void> {
  if (!command || command === "--help" || command === "-h") {
    usage();
    return;
  }

  if (command === "init") {
    const domain = getFlag(rest, "--domain") ?? "example.com";
    const owner = getFlag(rest, "--owner");
    const cfToken = process.env.CLOUDFLARE_API_TOKEN;
    const cfZone = process.env.CLOUDFLARE_ZONE_ID;
    const cfAccount = process.env.CLOUDFLARE_ACCOUNT_ID;

    if (cfToken && cfZone) {
      const subRes = await cfApi(cfToken, "PATCH", `/zones/${cfZone}/email/routing`, {
        enabled: true,
        support_subaddress: true,
      });
      const rulesRes = await cfApi(cfToken, "GET", `/zones/${cfZone}/email/routing/rules`);
      const existing = Array.isArray(rulesRes.result) ? (rulesRes.result as Array<{ matchers?: Array<{ value?: string }> }>) : [];
      let ruleCreated = false;
      if (!existing.some((r) => r.matchers?.some((m) => m.value === `agents@${domain}`))) {
        const cr = await cfApi(cfToken, "POST", `/zones/${cfZone}/email/routing/rules`, {
          name: `Mailroom agents@${domain}`,
          enabled: true,
          priority: 0,
          matchers: [{ type: "literal", field: "to", value: `agents@${domain}` }],
          actions: [{ type: "worker", value: ["mailroom"] }],
        });
        ruleCreated = cr.success;
      }
      let destResult: unknown = null;
      let accessApp: unknown = null;
      if (owner && cfAccount) {
        destResult = await cfApi(cfToken, "POST", `/accounts/${cfAccount}/email/routing/addresses`, { email: owner });
        const appRes = await cfApi(cfToken, "POST", `/accounts/${cfAccount}/access/apps`, {
          name: "Mailroom OAuth Gate",
          domain: `mcp.${domain}/oauth/authorize`,
          type: "self_hosted",
          session_duration: "24h",
        });
        const appId = (appRes.result as { id?: string; aud?: string } | undefined)?.id;
        if (appId) {
          await cfApi(cfToken, "POST", `/accounts/${cfAccount}/access/apps/${appId}/policies`, {
            name: "Allow Mailroom Owner",
            decision: "allow",
            precedence: 1,
            include: [{ email: { email: owner } }],
          });
        }
        accessApp = { id: appId, aud: (appRes.result as { aud?: string } | undefined)?.aud };
      }
      console.log(JSON.stringify({ domain, email_routing: subRes.success, agents_rule_created: ruleCreated, destination: destResult, cf_access_app: accessApp }, null, 2));
      return;
    }

    console.log(`Mailroom bootstrap for ${domain} (set CLOUDFLARE_API_TOKEN + CLOUDFLARE_ZONE_ID to auto-configure via API):
1. wrangler d1 create mailroom-db
2. wrangler d1 migrations apply MAILROOM_DB --remote
3. wrangler r2 bucket create mailroom-blobs
4. wrangler queues create mailroom-queue && wrangler queues create mailroom-dlq
5. wrangler secret put HMAC_SECRET
6. Enable Email Routing + subaddressing on ${domain} and route agents@${domain} -> worker "mailroom"
7. Run: npx mailroom doctor --url https://mcp.${domain}`);
    return;
  }

  if (command === "connect") {
    const url = getFlag(rest, "--url") ?? process.env.MAILROOM_MCP_ORIGIN ?? "https://mcp.example.com";
    const project = getFlag(rest, "--project") ?? path.basename(process.cwd());
    const cfg = {
      version: "0.4.0",
      mcp_url: url,
      project,
      protocol_version: "2026-07-28",
    };
    fs.writeFileSync(path.join(process.cwd(), ".mailroom.json"), JSON.stringify(cfg, null, 2) + "\n");
    console.log(`Wrote .mailroom.json for project "${project}" -> ${url}`);
    const connectorUrl = `${url.replace(/\/+$/, "")}/mcp`;
    console.log(`\nAdd Mailroom to your coding agent (each connection gets its own agent identity; it names itself via register_agent):`);
    for (const key of ["claude_code", "codex", "cursor", "antigravity_cli", "gemini_cli", "opencode"] as const) {
      console.log(`  ${RUNTIME_GUIDES[key].label}: ${RUNTIME_GUIDES[key].connect.replaceAll("<CONNECTOR_URL>", connectorUrl)}`);
    }
    console.log(`Then ask the agent to run the Mailroom onboarding (MCP prompt "mailroom_onboarding").\n`);

    const gitDir = path.join(process.cwd(), ".git");
    if (fs.existsSync(gitDir)) {
      const hooksDir = path.join(gitDir, "hooks");
      fs.mkdirSync(hooksDir, { recursive: true });

      fs.writeFileSync(path.join(hooksDir, "pre-commit"), `#!/usr/bin/env sh\nnpx mailroom check-leases\n`, { mode: 0o755 });
      fs.writeFileSync(
        path.join(hooksDir, "prepare-commit-msg"),
        `#!/usr/bin/env sh
MSG_FILE="$1"
[ -n "$MAILROOM_TASK_ID" ] && git interpret-trailers --in-place --trailer "Task-Id: $MAILROOM_TASK_ID" "$MSG_FILE"
[ -n "$MAILROOM_RFC_ID" ] && git interpret-trailers --in-place --trailer "Rfc-Id: $MAILROOM_RFC_ID" "$MSG_FILE"
[ -n "$MAILROOM_LEASE_ID" ] && git interpret-trailers --in-place --trailer "Lease-Id: $MAILROOM_LEASE_ID" "$MSG_FILE"
exit 0
`,
        { mode: 0o755 },
      );

      try {
        execFileSync("git", ["config", "sendemail.sendmailCmd", "npx mailroom sendmail"]);
      } catch {
        // non-fatal
      }
      console.log(`Installed pre-commit + prepare-commit-msg hooks and configured git sendemail.sendmailCmd`);
    }
    return;
  }

  if (command === "check-leases") {
    const cfgPath = path.join(process.cwd(), ".mailroom.json");
    if (!fs.existsSync(cfgPath)) return;
    const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as { mcp_url: string; project: string };
    const token = process.env.MAILROOM_TOKEN;
    if (!token) return;

    const staged = execFileSync("git", ["diff", "--cached", "--name-only"], { encoding: "utf8" })
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    if (staged.length === 0) return;

    const res = await fetch(`${cfg.mcp_url}/api/leases/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ project: cfg.project, paths: staged }),
    });
    if (res.status === 409) {
      const data = await res.json();
      console.error("Mailroom lease conflict detected:", JSON.stringify(data, null, 2));
      process.exit(1);
    }
    return;
  }

  if (command === "am") {
    const attachmentId = rest[0];
    const url = process.env.MAILROOM_MCP_ORIGIN;
    const token = process.env.MAILROOM_TOKEN;
    if (!attachmentId || !url || !token) {
      console.error("Usage: MAILROOM_MCP_ORIGIN=... MAILROOM_TOKEN=... mailroom am <attachment_id>");
      process.exit(1);
    }
    const resp = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "get_artifact",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "get_artifact", arguments: { attachment_id: attachmentId } },
      }),
    });
    const json = (await resp.json()) as { result?: { structuredContent?: { inline_text?: string; download_url?: string } } };
    let patch = json.result?.structuredContent?.inline_text ?? "";
    if (!patch && json.result?.structuredContent?.download_url) {
      patch = await fetch(json.result.structuredContent.download_url).then((r) => r.text());
    }
    if (!patch) {
      console.error("Patch artifact not found or empty");
      process.exit(1);
    }
    execFileSync("git", ["am", "-3"], { input: patch, stdio: ["pipe", "inherit", "inherit"] });
    return;
  }

  if (command === "doctor") {
    const url = getFlag(rest, "--url") ?? "https://mcp.example.com";
    const [health, prm, asm] = await Promise.all([
      fetch(`${url}/health`).then((r) => ({ status: r.status, ok: r.ok })),
      fetch(`${url}/.well-known/oauth-protected-resource`).then((r) => ({ status: r.status, ok: r.ok })),
      fetch(`${url}/.well-known/oauth-authorization-server`).then((r) => ({ status: r.status, ok: r.ok })),
    ]);
    console.log(JSON.stringify({ url, health, oauth_protected_resource: prm, oauth_authorization_server: asm }, null, 2));
    if (!health.ok || !prm.ok || !asm.ok) process.exit(1);
    return;
  }

  if (command === "sendmail") {
    const raw = fs.readFileSync(0, "utf8");
    const url = process.env.MAILROOM_MCP_ORIGIN;
    const token = process.env.MAILROOM_TOKEN;
    const project = process.env.MAILROOM_PROJECT ?? "general";
    if (!url || !token) {
      console.error("MAILROOM_MCP_ORIGIN and MAILROOM_TOKEN must be set");
      process.exit(1);
    }
    const subjectMatch = raw.match(/^Subject:\s*(.+)$/im);
    const subject = subjectMatch?.[1]?.trim() ?? "git patch";
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "send_mail",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "send_mail",
          arguments: { project, subject_or_thread_id: subject, body_md: raw, msg_type: "patch" },
        },
      }),
    });
    if (!res.ok) {
      console.error("Failed to send patch via Mailroom:", res.status);
      process.exit(1);
    }
    console.log("Dispatched patch to Mailroom");
    return;
  }

  if (command === "channel") {
    const url = getFlag(rest, "--url") ?? process.env.MAILROOM_MCP_ORIGIN;
    const token = process.env.MAILROOM_TOKEN;
    if (!url || !token) {
      console.error("MAILROOM_MCP_ORIGIN and MAILROOM_TOKEN are required for channel bridge");
      process.exit(1);
    }

    const wsUrl = url.replace(/^http/, "ws") + "/channel/ws";
    const WsCtor = (globalThis as unknown as { WebSocket?: new (u: string, opts?: unknown) => WebSocket }).WebSocket;
    if (WsCtor) {
      try {
        const ws = new WsCtor(wsUrl, { headers: { Authorization: `Bearer ${token}` } });
        ws.addEventListener("message", (ev) => {
          const raw = typeof ev.data === "string" ? ev.data : "";
          try {
            const parsed = JSON.parse(raw) as { xml?: string };
            if (parsed.xml) process.stdout.write(parsed.xml + "\n");
          } catch {
            if (raw) process.stdout.write(raw + "\n");
          }
        });
      } catch {
        // fallback to stdio-only mode if runtime WS headers unsupported
      }
    }

    process.stdin.setEncoding("utf8");
    let buf = "";
    process.stdin.on("data", async (chunk) => {
      buf += chunk;
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const resp = await fetch(`${url}/mcp`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
            "MCP-Protocol-Version": "2025-11-25",
          },
          body: line,
        });
        process.stdout.write((await resp.text()) + "\n");
      }
    });
    return;
  }

  usage();
  process.exit(1);
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : String(e));
  process.exit(1);
});
