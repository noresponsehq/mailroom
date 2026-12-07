import { describe, expect, it } from "vitest";
import { acquireLeases, checkPathConflicts, releaseLeases } from "../src/coordination/leases.js";
import { claimTask, createTask } from "../src/coordination/tasks.js";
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

describe("05. All-or-Nothing Sorted Resource Leases", () => {
  it("acquires sorted path globs atomically and rejects conflicting peers with zero partial leases", async () => {
    const { env } = await createTestEnv();
    const t1 = await createTask(env.MAILROOM_DB, { id: "T1", project: "mailroom", title: "Edit auth" });
    const t2 = await createTask(env.MAILROOM_DB, { id: "T2", project: "mailroom", title: "Edit auth + ui" });
    await claimTask(env.MAILROOM_DB, claude, t1.id);
    await claimTask(env.MAILROOM_DB, dots, t2.id);

    const a1 = await acquireLeases(env.MAILROOM_DB, claude, {
      project: "mailroom",
      globs: ["src/auth/*", "src/db/batch.ts"],
      task_id: t1.id,
      claim_epoch: 1,
    });
    expect(a1.ok).toBe(true);
    if (a1.ok) expect(a1.value.map((l) => l.path_glob)).toEqual(["src/auth/*", "src/db/batch.ts"]);

    const a2 = await acquireLeases(env.MAILROOM_DB, dots, {
      project: "mailroom",
      globs: ["src/ui/board.ts", "src/auth/oauth.ts"],
      task_id: t2.id,
      claim_epoch: 1,
    });
    expect(a2.ok).toBe(false);
    if (!a2.ok) expect(a2.error.code).toBe("LEASE_CONFLICT");

    const conflictsForUi = await checkPathConflicts(env.MAILROOM_DB, "mailroom", ["src/ui/board.ts"]);
    expect(conflictsForUi.length).toBe(0);

    const rel = await releaseLeases(env.MAILROOM_DB, claude, { project: "mailroom", task_id: t1.id, claim_epoch: 1 });
    expect(rel.ok && rel.value.released).toBe(2);
  });
});
