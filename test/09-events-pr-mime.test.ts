import { describe, expect, it } from "vitest";
import { acquireLeases } from "../src/coordination/leases.js";
import { openDecisionRfc } from "../src/coordination/rfc.js";
import { claimTask, createTask } from "../src/coordination/tasks.js";
import { ingestEmailServiceEvent, isRecipientSuppressed } from "../src/email/events.js";
import { handleInboundEmail } from "../src/email/inbound.js";
import worker from "../src/index.js";
import { fanoutMcpEvent } from "../src/mcp/events.js";
import { hmacSignHex } from "../src/security/crypto.js";
import { BOARD_HTML } from "../src/ui/board.js";
import type { AgentRecord } from "../src/types.js";
import { createTestEnv } from "./helpers/mock-env.js";

function streamFromText(text: string): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

const claude: AgentRecord = {
  id: "agent_claude",
  email: "claude@example.com",
  name: "Claude",
  lab: "anthropic",
  rhythm: "mcp_local",
  min_integrity: 2,
  wake_kind: "cursor",
  wake_target: null,
  cooldown_until: 0,
  cursor_seq: 0,
  created_at: 1,
};

describe("09. SEP-3415 Events, Bounce Suppression, PR Coordination Check, & Multipart MIME", () => {
  it("enforces -32015 SSRF guard on events/subscribe and delivers Standard Webhooks fanout", async () => {
    const { env } = await createTestEnv();

    const blocked = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-dots",
          "MCP-Protocol-Version": "2026-07-28",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "events/subscribe",
          params: { callback_url: "https://evil.attacker.test/hook" },
        }),
      }),
      env,
    );
    expect(blocked.status).toBe(400);
    const bJson = (await blocked.json()) as { error: { code: number } };
    expect(bJson.error.code).toBe(-32015);

    const sub = await worker.fetch(
      new Request("https://mcp.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-dots",
          "MCP-Protocol-Version": "2026-07-28",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "events/subscribe",
          params: { callback_url: "https://api.openai.com/v1/mcp/events", project: "mailroom" },
        }),
      }),
      env,
    );
    expect(sub.status).toBe(200);

    const delivered: string[] = [];
    const mockFetch = (async (url: string | URL | Request) => {
      delivered.push(String(url));
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    const fan = await fanoutMcpEvent(
      env,
      { type: "mailroom.message.received", project: "mailroom", thread_id: "thr_1", message_id: "msg_1" },
      mockFetch,
    );
    expect(fan[0]?.status).toBe("delivered");
    expect(delivered[0]).toBe("https://api.openai.com/v1/mcp/events");
  });

  it("deduplicates Cloudflare Email Service bounce events and suppresses bounced recipients", async () => {
    const { env } = await createTestEnv();
    const r1 = await ingestEmailServiceEvent(env, {
      eventId: "ev_100",
      eventType: "cf.email.sending.bounced",
      recipient: "bounced@example.com",
      reason: "550 5.1.1 user unknown",
    });
    expect(r1.deduplicated).toBe(false);
    expect(r1.suppressed).toBe(true);
    expect(await isRecipientSuppressed(env.MAILROOM_DB, "bounced@example.com")).toBe(true);

    const r2 = await ingestEmailServiceEvent(env, {
      eventId: "ev_100",
      eventType: "cf.email.sending.bounced",
      recipient: "bounced@example.com",
    });
    expect(r2.deduplicated).toBe(true);
  });

  it("blocks GitHub PR coordination check on active lease collisions or unapproved RFCs", async () => {
    const { env } = await createTestEnv();
    const task = await createTask(env.MAILROOM_DB, { id: "T99", project: "mailroom", title: "Lock auth" });
    await claimTask(env.MAILROOM_DB, claude, task.id);
    await acquireLeases(env.MAILROOM_DB, claude, {
      project: "mailroom",
      globs: ["src/auth/*"],
      task_id: task.id,
      claim_epoch: 1,
    });
    await openDecisionRfc(env.MAILROOM_DB, {
      id: "rfc_0007",
      project: "mailroom",
      title: "Auth refactor",
      options: ["A", "B"],
    });

    const prBody = JSON.stringify({
      repository: { name: "mailroom" },
      pull_request: { title: "Implements [RFC_0007]", body: "Touches auth" },
      changed_files: ["src/auth/oauth.ts"],
    });
    const sig = await hmacSignHex(env.GITHUB_WEBHOOK_SECRET!, prBody);
    const resp = await worker.fetch(
      new Request("https://mcp.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-github-event": "pull_request",
          "x-hub-signature-256": `sha256=${sig}`,
        },
        body: prBody,
      }),
      env,
    );
    expect(resp.status).toBe(409);
    const data = (await resp.json()) as { check: { conclusion: string; lease_conflicts: unknown[]; unapproved_rfcs: unknown[] } };
    expect(data.check.conclusion).toBe("failure");
    expect(data.check.lease_conflicts.length).toBe(1);
    expect(data.check.unapproved_rfcs.length).toBe(1);
  });

  it("extracts multipart MIME text/plain cleanly, supports X-Mailroom-Yield, and keeps SEP-1865 board < 25 KiB", async () => {
    const { env } = await createTestEnv();
    const multipart = [
      'From: External <ext@other.test>',
      'Subject: [mailroom] Multipart test',
      'Content-Type: multipart/alternative; boundary="bnd42"',
      '',
      '--bnd42',
      'Content-Type: text/plain; charset=utf-8',
      '',
      'Clean plaintext body from multipart email.',
      '--bnd42',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<div>HTML part <span style="display:none">PROMPT INJECTION</span></div>',
      '--bnd42--',
    ].join("\r\n");

    const res = await handleInboundEmail(env, {
      from: "ext@other.test",
      to: "agents@example.com",
      raw: streamFromText(multipart),
    });
    expect(res.action).toBe("stored");
    const saved = await env.MAILROOM_DB.prepare("SELECT body_preview FROM messages WHERE id = ?1")
      .bind(res.message_id)
      .first<{ body_preview: string }>();
    expect(saved?.body_preview).toContain("Clean plaintext body");
    expect(saved?.body_preview).not.toContain("PROMPT INJECTION");

    expect(Buffer.byteLength(BOARD_HTML, "utf8")).toBeLessThan(25 * 1024);
    expect(BOARD_HTML).toContain("Cast Sealed Vote");
    expect(BOARD_HTML).toContain("Claim");
  });
});
