import { describe, expect, it } from "vitest";
import { openDecisionRfc } from "../src/coordination/rfc.js";
import { handleInboundEmail } from "../src/email/inbound.js";
import worker from "../src/index.js";
import { hmacSignHex } from "../src/security/crypto.js";
import { INTEGRITY } from "../src/types.js";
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

describe("08. Inbound Streaming R2 Tee, JMAP, .mobileconfig, & GitHub CI Webhooks", () => {
  it("streams raw .eml to R2, seals inbound +rfc_ votes, and approves quarantined proposals for verified owner", async () => {
    const { env, r2Store } = await createTestEnv();
    const rfc = await openDecisionRfc(env.MAILROOM_DB, {
      id: "rfc_42",
      project: "mailroom",
      title: "Pick storage",
      options: ["A", "B"],
      quorum: 2,
    });
    expect(rfc.ok).toBe(true);

    const voteRaw = [
      "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=example.com; dmarc=pass",
      "From: Owner <owner@example.com>",
      "Subject: Re: [RFC-42] Pick storage",
      "",
      "choice: A because it is simpler",
    ].join("\r\n");

    const voteRes = await handleInboundEmail(env, {
      from: "owner@example.com",
      to: "agents+rfc_rfc_42@example.com",
      raw: streamFromText(voteRaw),
    });
    expect(voteRes.action).toBe("sealed_rfc_vote");
    expect(voteRes.integrity_floor).toBe(INTEGRITY.HUMAN_VERIFIED);
    expect(r2Store.has(voteRes.r2_eml_key)).toBe(true);

    await env.MAILROOM_DB.prepare(
      "INSERT INTO messages (id, thread_id, project, principal, integrity_floor, subject, body_preview, created_at) VALUES ('msg_q1', 'thr_1', 'mailroom', 'agent@example.com', 1, 'Tainted', 'body', 1)",
    ).run();
    await env.MAILROOM_DB.prepare(
      "INSERT INTO action_proposals (id, message_id, agent_id, summary, integrity_floor, approval_nonce, status, created_at) VALUES ('prop_1', 'msg_q1', 'agent_claude', 'run', 1, 'nonce99', 'quarantined', 1)",
    ).run();

    const approveRaw = [
      "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=example.com; dmarc=pass",
      "From: Owner <owner@example.com>",
      "Subject: Approve",
      "",
      "Approved",
    ].join("\r\n");

    const appRes = await handleInboundEmail(env, {
      from: "owner@example.com",
      to: "agents+approve_nonce99@example.com",
      raw: streamFromText(approveRaw),
    });
    expect(appRes.action).toBe("approved_proposal");
  });

  it("serves JMAP session/methods, .mobileconfig, and HMAC-verified GitHub CI webhook receipts", async () => {
    const { env } = await createTestEnv();

    const jmapSess = await worker.fetch(
      new Request("https://mail.example.com/.well-known/jmap", {
        headers: { Authorization: "Bearer tok-claude" },
      }),
      env,
    );
    expect(jmapSess.status).toBe(200);
    const sessJson = (await jmapSess.json()) as { apiUrl: string };
    expect(sessJson.apiUrl).toBe("https://mail.example.com/jmap");

    const jmapCall = await worker.fetch(
      new Request("https://mail.example.com/jmap", {
        method: "POST",
        headers: { Authorization: "Bearer tok-claude", "Content-Type": "application/json" },
        body: JSON.stringify({ methodCalls: [["Mailbox/get", {}, "c1"]] }),
      }),
      env,
    );
    expect(jmapCall.status).toBe(200);

    const cfg = await worker.fetch(new Request("https://mail.example.com/profile.mobileconfig"), env);
    expect(cfg.status).toBe(200);
    expect(await cfg.text()).toContain("com.apple.webClip.managed");

    const ghBody = JSON.stringify({ check_run: { conclusion: "success", head_sha: "abc123def" } });
    const sig = await hmacSignHex(env.GITHUB_WEBHOOK_SECRET!, ghBody);
    const ghRes = await worker.fetch(
      new Request("https://mcp.example.com/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-github-event": "check_run",
          "x-hub-signature-256": `sha256=${sig}`,
        },
        body: ghBody,
      }),
      env,
    );
    expect(ghRes.status).toBe(200);
    const ghJson = (await ghRes.json()) as { receipt_id: string; exit_code: number };
    expect(ghJson.receipt_id).toMatch(/^rcpt_/);
    expect(ghJson.exit_code).toBe(0);
  });
});
