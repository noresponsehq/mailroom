import { describe, expect, it } from "vitest";
import { claimHumanAlert, dispatchAgentWake, triggerP0Fallbacks, validateWebhookUrl } from "../src/wake/dispatcher.js";
import { INTEGRITY, type AgentRecord } from "../src/types.js";
import { createTestEnv } from "./helpers/mock-env.js";

describe("07. Wake Bus SSRF Hardening, Taint Suppression, & P0 Alert Arbiter", () => {
  it("blocks private IPs, HTTP, and non-allowlisted webhook hosts", () => {
    expect(validateWebhookUrl("http://api.openai.com/hook").ok).toBe(false);
    expect(validateWebhookUrl("https://169.254.169.254/latest/meta-data").ok).toBe(false);
    expect(validateWebhookUrl("https://evil.attacker.test/hook").ok).toBe(false);
    expect(validateWebhookUrl("https://api.openai.com/v1/mcp/events").ok).toBe(true);
  });

  it("suppresses wakes on tainted messages and enforces idempotency + Standard Webhooks headers", async () => {
    const { env } = await createTestEnv();
    const calls: Array<{ url: string; headers: Record<string, string> }> = [];
    const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), headers: (init?.headers as Record<string, string>) ?? {} });
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    const dots: AgentRecord = {
      id: "agent_dots",
      email: "dots@example.com",
      name: "Dots",
      lab: "openai",
      rhythm: "cloud_async",
      min_integrity: 2,
      wake_kind: "mcp_events",
      wake_target: "https://api.openai.com/v1/mcp/events",
      cooldown_until: 0,
      cursor_seq: 0,
      created_at: 1,
    };

    const suppressed = await dispatchAgentWake(
      env,
      dots,
      {
        idempotency_key: "w1",
        thread_id: "thr_1",
        message_id: "msg_1",
        integrity_floor: INTEGRITY.EXTERNAL_TAINTED,
        summary: "Tainted mail",
      },
      mockFetch,
    );
    expect(suppressed.ok && suppressed.value.status).toBe("suppressed_taint");
    expect(calls.length).toBe(0);

    const delivered = await dispatchAgentWake(
      env,
      dots,
      {
        idempotency_key: "w2",
        thread_id: "thr_1",
        message_id: "msg_2",
        integrity_floor: INTEGRITY.INTERNAL_CLEAN,
        summary: "Clean internal update",
      },
      mockFetch,
    );
    expect(delivered.ok && delivered.value.status).toBe("delivered");
    expect(calls[0]?.headers["webhook-id"]).toMatch(/^evt_/);

    const dup = await dispatchAgentWake(
      env,
      dots,
      {
        idempotency_key: "w2",
        thread_id: "thr_1",
        message_id: "msg_2",
        integrity_floor: INTEGRITY.INTERNAL_CLEAN,
        summary: "Clean internal update",
      },
      mockFetch,
    );
    expect(dup.ok && dup.value.status).toBe("deduplicated");
    expect(calls.length).toBe(1);
  });

  it("deduplicates human alerts across labs and fires P0 fallback after 10 minutes", async () => {
    const { env, sentEmails } = await createTestEnv();
    const t0 = new Date("2026-12-07T12:00:00Z");

    const c1 = await claimHumanAlert(env, "agent_duet", { dedup_key: "outage-1", category: "infra", urgency: "P0", summary: "Worker down" }, t0);
    const c2 = await claimHumanAlert(env, "agent_dots", { dedup_key: "outage-1", category: "infra", urgency: "P0", summary: "Worker down" }, t0);
    expect(c1.claimed).toBe(true);
    expect(c2.claimed).toBe(false);
    expect(c2.owner_agent_id).toBe("agent_duet");

    const fired = await triggerP0Fallbacks(env, t0.getTime() + 601_000);
    expect(fired).toBe(1);
    expect(sentEmails.length).toBe(1);
  });
});
