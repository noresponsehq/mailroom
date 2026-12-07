import { describe, expect, it } from "vitest";
import { claimTask, createTask, mintExecutionReceipt, submitTaskProof, yieldTask } from "../src/coordination/tasks.js";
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

const dots: AgentRecord = {
  ...claude,
  id: "agent_dots",
  email: "dots@example.com",
  name: "Dots",
  lab: "openai",
  rhythm: "cloud_async",
};

describe("04. Fenced Tasks, Quota Yield, & Receipt-Gated Closure", () => {
  it("rejects resurrected quota zombies with STALE_CLAIM_EPOCH and supports cooperative yield", async () => {
    const { env } = await createTestEnv();
    await env.MAILROOM_DB.prepare(
      "INSERT INTO agents (id, email, name, lab, created_at) VALUES ('agent_claude', 'claude@example.com', 'Claude', 'anthropic', 1)",
    ).run();

    const task = await createTask(env.MAILROOM_DB, { id: "TSK-1", project: "k4", title: "Verify cipher" });
    const c1 = await claimTask(env.MAILROOM_DB, claude, task.id);
    expect(c1.ok && c1.value.claim_epoch).toBe(1);

    const yielded = await yieldTask(env.MAILROOM_DB, claude, task.id, 1, 600, {
      completed_steps: ["parsed corpus"],
      artifact_r2_keys: ["blobs/sha256/aa/aabb"],
      next_step: "run scoring",
    });
    expect(yielded.ok && yielded.value.status).toBe("yielded");

    const c2 = await claimTask(env.MAILROOM_DB, dots, task.id);
    expect(c2.ok && c2.value.claim_epoch).toBe(2);

    const staleProof = await submitTaskProof(env, claude, {
      task_id: task.id,
      claim_epoch: 1,
      state_hash: "sha_abc",
      receipt_ids: ["rcpt_fake"],
    });
    expect(staleProof.ok).toBe(false);
    if (!staleProof.ok) expect(staleProof.error.code).toBe("STALE_CLAIM_EPOCH");
  });

  it("closes tasks only with valid HMAC execution_receipts or cross-family blind witnesses", async () => {
    const { env } = await createTestEnv();
    const t1 = await createTask(env.MAILROOM_DB, { id: "TSK-2", project: "k4", title: "Run CI" });
    await claimTask(env.MAILROOM_DB, claude, t1.id);

    const forged = await submitTaskProof(env, claude, {
      task_id: t1.id,
      claim_epoch: 1,
      state_hash: "commit_123",
      receipt_ids: ["rcpt_forged"],
    });
    expect(forged.ok).toBe(false);

    const rcpt = await mintExecutionReceipt(env, {
      kind: "ci_check",
      task_id: t1.id,
      claim_epoch: 1,
      state_hash: "commit_123",
      exit_code: 0,
      issuer: "github:check_run",
    });
    const closed = await submitTaskProof(env, claude, {
      task_id: t1.id,
      claim_epoch: 1,
      state_hash: "commit_123",
      receipt_ids: [rcpt.id],
    });
    expect(closed.ok && closed.value.status).toBe("done");

    const t2 = await createTask(env.MAILROOM_DB, { id: "TSK-3", project: "k4", title: "Review doc" });
    await claimTask(env.MAILROOM_DB, claude, t2.id);

    const sameLabWitness = await submitTaskProof(env, claude, {
      task_id: t2.id,
      claim_epoch: 1,
      state_hash: "doc_v1",
      receipt_ids: [],
      witness_mode: true,
    });
    expect(sameLabWitness.ok).toBe(false);

    const crossLabWitness = await submitTaskProof(env, dots, {
      task_id: t2.id,
      claim_epoch: 1,
      state_hash: "doc_v1",
      receipt_ids: [],
      witness_mode: true,
    });
    expect(crossLabWitness.ok && crossLabWitness.value.status).toBe("done");
  });
});
