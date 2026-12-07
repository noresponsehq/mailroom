import { describe, expect, it } from "vitest";
import { castDecisionVote, getRfcView, openDecisionRfc } from "../src/coordination/rfc.js";
import { mintExecutionReceipt } from "../src/coordination/tasks.js";
import type { AgentRecord } from "../src/types.js";
import { createTestEnv } from "./helpers/mock-env.js";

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

const dots: AgentRecord = { ...claude, id: "agent_dots", email: "dots@example.com", lab: "openai" };
const gemini: AgentRecord = { ...claude, id: "agent_gemini", email: "gemini@example.com", lab: "google" };

describe("06. Two-Phase Blind-Commit RFCs & Receipt-Gated Minority Sentinel", () => {
  it("seals peer votes during open_blind and unseals on cross-lab quorum", async () => {
    const { env } = await createTestEnv();
    const opened = await openDecisionRfc(env.MAILROOM_DB, {
      project: "mailroom",
      title: "Choose queue retry backoff",
      options: ["A_exponential", "B_linear"],
      quorum: 2,
    });
    expect(opened.ok).toBe(true);
    const rfcId = opened.ok ? opened.value.id : "";

    await castDecisionVote(env, claude, { rfc_id: rfcId, choice: "A_exponential", rationale: "Avoids thundering herd" });

    const peerView = await getRfcView(env.MAILROOM_DB, rfcId, dots.id);
    expect(peerView?.rfc.status).toBe("open_blind");
    expect(peerView?.votes[0]?.choice).toBeUndefined();
    expect(peerView?.votes[0]?.sealed).toBe(1);

    const v2 = await castDecisionVote(env, dots, { rfc_id: rfcId, choice: "A_exponential", rationale: "Matches CF defaults" });
    expect(v2.ok && v2.value.rfc.status).toBe("decided");
    expect(v2.ok && v2.value.rfc.winning_option).toBe("A_exponential");
  });

  it("rejects forged blocking_evidence receipts and halts majority closure on valid HMAC Minority Sentinel receipt", async () => {
    const { env } = await createTestEnv();
    const opened = await openDecisionRfc(env.MAILROOM_DB, {
      project: "mailroom",
      title: "Ship migration v2",
      options: ["ship", "hold"],
      quorum: 3,
    });
    const rfcId = opened.ok ? opened.value.id : "";

    await castDecisionVote(env, claude, { rfc_id: rfcId, choice: "ship", rationale: "Looks good" });
    await castDecisionVote(env, dots, { rfc_id: rfcId, choice: "ship", rationale: "LGTM" });

    const forgedVeto = await castDecisionVote(env, gemini, {
      rfc_id: rfcId,
      choice: "hold",
      rationale: "I feel uneasy",
      blocking_evidence_receipt_id: "rcpt_fake_unverified",
    });
    expect(forgedVeto.ok).toBe(false);

    const reproReceipt = await mintExecutionReceipt(env, {
      kind: "test_run",
      state_hash: "mig_v2",
      exit_code: 1,
      issuer: "ci:repro",
    });

    const validVeto = await castDecisionVote(env, gemini, {
      rfc_id: rfcId,
      choice: "hold",
      rationale: "Repro fails D1 100-param cap",
      blocking_evidence_receipt_id: reproReceipt.id,
    });
    expect(validVeto.ok && validVeto.value.rfc.status).toBe("blocked_sentinel");
  });
});
