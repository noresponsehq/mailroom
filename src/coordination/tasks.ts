import { appError, err, ok, type AppError, type Result } from "../result.js";
import { hmacSignHex, hmacVerifyHex, randomId } from "../security/crypto.js";
import type { AgentRecord, Env, ExecutionReceiptRecord, TaskRecord } from "../types.js";

const RHYTHM_TTL_MS: Record<AgentRecord["rhythm"], number> = {
  mcp_local: 300_000,
  cloud_async: 1_800_000,
};

export async function createTask(
  db: D1Database,
  params: { id?: string; project: string; title: string; acceptance_spec?: string },
): Promise<TaskRecord> {
  const id = params.id ?? randomId("tsk");
  const now = Date.now();
  await db
    .prepare(
      `INSERT INTO tasks (id, project, title, acceptance_spec, status, claim_epoch, heartbeat_expires_at, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, 'open', 0, 0, ?5, ?5)`,
    )
    .bind(id, params.project, params.title, params.acceptance_spec ?? "", now)
    .run();

  return (await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(id).first<TaskRecord>())!;
}

export async function claimTask(
  db: D1Database,
  agent: AgentRecord,
  taskId: string,
): Promise<Result<TaskRecord, AppError>> {
  const now = Date.now();
  const ttl = RHYTHM_TTL_MS[agent.rhythm] ?? 1_800_000;
  const expiresAt = now + ttl;

  const current = await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(taskId).first<TaskRecord>();
  if (!current) return err(appError("NOT_FOUND", 404, `Task ${taskId} not found`));
  if (current.status === "done") return err(appError("CONFLICT", 409, `Task ${taskId} is already done`));
  if (current.status === "claimed" && current.heartbeat_expires_at > now && current.claimant_agent_id !== agent.id) {
    return err(appError("CONFLICT", 409, `Task ${taskId} is currently claimed by ${current.claimant_agent_id}`));
  }

  const nextEpoch = current.claim_epoch + 1;
  const res = await db
    .prepare(
      `UPDATE tasks
       SET status = 'claimed', claimant_agent_id = ?1, claimant_lab = ?2, claim_epoch = ?3, heartbeat_expires_at = ?4, updated_at = ?5
       WHERE id = ?6 AND claim_epoch = ?7`,
    )
    .bind(agent.id, agent.lab, nextEpoch, expiresAt, now, taskId, current.claim_epoch)
    .run();

  if (!res.meta.changes) {
    return err(appError("STALE_CLAIM_EPOCH", 409, "Concurrent claim changed claim_epoch"));
  }

  const updated = await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(taskId).first<TaskRecord>();
  return ok(updated!);
}

export async function heartbeatTask(
  db: D1Database,
  agent: AgentRecord,
  taskId: string,
  claimEpoch: number,
): Promise<Result<TaskRecord, AppError>> {
  const now = Date.now();
  const expiresAt = now + (RHYTHM_TTL_MS[agent.rhythm] ?? 1_800_000);
  const res = await db
    .prepare(
      `UPDATE tasks SET heartbeat_expires_at = ?1, updated_at = ?2
       WHERE id = ?3 AND claim_epoch = ?4 AND claimant_agent_id = ?5 AND status = 'claimed'`,
    )
    .bind(expiresAt, now, taskId, claimEpoch, agent.id)
    .run();

  if (!res.meta.changes) {
    return err(appError("STALE_CLAIM_EPOCH", 409, "Stale claim_epoch or task no longer claimed by caller"));
  }
  const updated = await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(taskId).first<TaskRecord>();
  return ok(updated!);
}

export async function yieldTask(
  db: D1Database,
  agent: AgentRecord,
  taskId: string,
  claimEpoch: number,
  retryAfterSec: number,
  handoffPacket: { completed_steps: string[]; artifact_r2_keys: string[]; next_step: string },
): Promise<Result<TaskRecord, AppError>> {
  const now = Date.now();
  const cooldownUntil = now + Math.max(60, retryAfterSec) * 1000;

  const task = await db
    .prepare("SELECT * FROM tasks WHERE id = ?1 AND claim_epoch = ?2 AND claimant_agent_id = ?3")
    .bind(taskId, claimEpoch, agent.id)
    .first<TaskRecord>();
  if (!task) {
    return err(appError("STALE_CLAIM_EPOCH", 409, "Stale claim_epoch on yield_task"));
  }

  await db.batch([
    db
      .prepare(
        `UPDATE tasks SET status = 'yielded', handoff_json = ?1, heartbeat_expires_at = 0, updated_at = ?2
         WHERE id = ?3 AND claim_epoch = ?4`,
      )
      .bind(JSON.stringify(handoffPacket), now, taskId, claimEpoch),
    db
      .prepare("DELETE FROM resource_leases WHERE task_id = ?1 AND claim_epoch = ?2")
      .bind(taskId, claimEpoch),
    db
      .prepare("UPDATE agents SET cooldown_until = ?1 WHERE id = ?2")
      .bind(cooldownUntil, agent.id),
  ]);

  const updated = await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(taskId).first<TaskRecord>();
  return ok(updated!);
}

export async function mintExecutionReceipt(
  env: Env,
  params: {
    kind: ExecutionReceiptRecord["kind"];
    task_id?: string | null;
    claim_epoch?: number | null;
    state_hash?: string | null;
    exit_code?: number | null;
    artifact_id?: string | null;
    issuer: string;
  },
): Promise<ExecutionReceiptRecord> {
  const id = randomId("rcpt");
  const now = Date.now();
  const payload = [
    id,
    params.kind,
    params.task_id ?? "",
    params.claim_epoch ?? "",
    params.state_hash ?? "",
    params.exit_code ?? "",
    params.artifact_id ?? "",
    params.issuer,
    now,
  ].join("|");
  const hmacSig = await hmacSignHex(env.HMAC_SECRET, payload);

  await env.MAILROOM_DB.prepare(
    `INSERT INTO execution_receipts
     (id, kind, task_id, claim_epoch, state_hash, exit_code, artifact_id, issuer, hmac_sig, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
  )
    .bind(
      id,
      params.kind,
      params.task_id ?? null,
      params.claim_epoch ?? null,
      params.state_hash ?? null,
      params.exit_code ?? null,
      params.artifact_id ?? null,
      params.issuer,
      hmacSig,
      now,
    )
    .run();

  return {
    id,
    kind: params.kind,
    task_id: params.task_id ?? null,
    claim_epoch: params.claim_epoch ?? null,
    state_hash: params.state_hash ?? null,
    exit_code: params.exit_code ?? null,
    artifact_id: params.artifact_id ?? null,
    issuer: params.issuer,
    hmac_sig: hmacSig,
    created_at: now,
  };
}

export async function verifyExecutionReceipt(
  env: Env,
  receiptId: string,
): Promise<ExecutionReceiptRecord | null> {
  const rec = await env.MAILROOM_DB.prepare("SELECT * FROM execution_receipts WHERE id = ?1")
    .bind(receiptId)
    .first<ExecutionReceiptRecord>();
  if (!rec) return null;

  const payload = [
    rec.id,
    rec.kind,
    rec.task_id ?? "",
    rec.claim_epoch ?? "",
    rec.state_hash ?? "",
    rec.exit_code ?? "",
    rec.artifact_id ?? "",
    rec.issuer,
    rec.created_at,
  ].join("|");

  const valid = await hmacVerifyHex(env.HMAC_SECRET, payload, rec.hmac_sig);
  return valid ? rec : null;
}

export async function submitTaskProof(
  env: Env,
  agent: AgentRecord,
  params: {
    task_id: string;
    claim_epoch: number;
    state_hash: string;
    receipt_ids: string[];
    witness_mode?: boolean;
  },
): Promise<Result<TaskRecord, AppError>> {
  const task = await env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE id = ?1")
    .bind(params.task_id)
    .first<TaskRecord>();
  if (!task) return err(appError("NOT_FOUND", 404, `Task ${params.task_id} not found`));
  if (task.claim_epoch !== params.claim_epoch) {
    return err(appError("STALE_CLAIM_EPOCH", 409, "Stale claim_epoch on submit_task_proof"));
  }

  if (params.witness_mode) {
    if (task.claimant_lab && task.claimant_lab.toLowerCase() === agent.lab.toLowerCase()) {
      return err(
        appError(
          "FORBIDDEN",
          403,
          "Cross-family blind witness requires verifier.lab !== claimant.lab",
        ),
      );
    }
    const witnessReceipt = await mintExecutionReceipt(env, {
      kind: "blind_witness",
      task_id: task.id,
      claim_epoch: task.claim_epoch,
      state_hash: params.state_hash,
      exit_code: 0,
      issuer: `witness:${agent.lab}:${agent.id}`,
    });
    const now = Date.now();
    await env.MAILROOM_DB.batch([
      env.MAILROOM_DB.prepare(
        "UPDATE tasks SET status = 'done', state_hash = ?1, updated_at = ?2 WHERE id = ?3 AND claim_epoch = ?4",
      ).bind(params.state_hash, now, task.id, task.claim_epoch),
      env.MAILROOM_DB.prepare("DELETE FROM resource_leases WHERE task_id = ?1 AND claim_epoch = ?2").bind(
        task.id,
        task.claim_epoch,
      ),
    ]);
    const done = await env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE id = ?1").bind(task.id).first<TaskRecord>();
    return ok({ ...done!, handoff_json: JSON.stringify({ witness_receipt_id: witnessReceipt.id }) });
  }

  if (task.claimant_agent_id !== agent.id) {
    return err(appError("FORBIDDEN", 403, "Only the active claimant can submit deterministic proof"));
  }

  if (params.receipt_ids.length === 0) {
    return err(appError("BAD_REQUEST", 400, "At least one verified execution_receipt is required to close a task"));
  }

  let verifiedLaneA = false;
  for (const rid of params.receipt_ids) {
    const rec = await verifyExecutionReceipt(env, rid);
    if (!rec) continue;
    const hashMatches = !rec.state_hash || rec.state_hash === params.state_hash;
    const exitOk = rec.exit_code === null || rec.exit_code === 0;
    if (hashMatches && exitOk && (rec.kind === "ci_check" || rec.kind === "test_run" || rec.kind === "r2_artifact")) {
      verifiedLaneA = true;
      break;
    }
  }

  if (!verifiedLaneA) {
    return err(
      appError(
        "FORBIDDEN",
        403,
        "No valid HMAC-verified execution_receipt matched state_hash with exit_code=0",
      ),
    );
  }

  const now = Date.now();
  await env.MAILROOM_DB.batch([
    env.MAILROOM_DB.prepare(
      "UPDATE tasks SET status = 'done', state_hash = ?1, updated_at = ?2 WHERE id = ?3 AND claim_epoch = ?4",
    ).bind(params.state_hash, now, task.id, task.claim_epoch),
    env.MAILROOM_DB.prepare("DELETE FROM resource_leases WHERE task_id = ?1 AND claim_epoch = ?2").bind(
      task.id,
      task.claim_epoch,
    ),
  ]);

  const updated = await env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE id = ?1").bind(task.id).first<TaskRecord>();
  return ok(updated!);
}

export async function reapExpiredTasksAndLeases(db: D1Database, now = Date.now()): Promise<{
  reaped_leases: number;
  reaped_tasks: number;
}> {
  const [leaseRes, taskRes] = await db.batch([
    db.prepare("DELETE FROM resource_leases WHERE expires_at <= ?1").bind(now),
    db
      .prepare(
        "UPDATE tasks SET status = 'open', heartbeat_expires_at = 0, updated_at = ?1 WHERE status = 'claimed' AND heartbeat_expires_at > 0 AND heartbeat_expires_at <= ?1",
      )
      .bind(now),
  ]);

  return {
    reaped_leases: leaseRes?.meta?.changes ?? 0,
    reaped_tasks: taskRes?.meta?.changes ?? 0,
  };
}
