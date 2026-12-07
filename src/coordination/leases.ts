import { appError, err, ok, type AppError, type Result } from "../result.js";
import { randomId } from "../security/crypto.js";
import type { AgentRecord, LeaseRecord, TaskRecord } from "../types.js";

export function globsOverlap(a: string, b: string): boolean {
  if (a === b) return true;
  const normA = a.replace(/\*+$/, "");
  const normB = b.replace(/\*+$/, "");
  return normA.startsWith(normB) || normB.startsWith(normA);
}

export async function acquireLeases(
  db: D1Database,
  agent: AgentRecord,
  params: {
    project: string;
    globs: string[];
    task_id: string;
    claim_epoch: number;
    ttl_sec?: number;
  },
): Promise<Result<LeaseRecord[], AppError>> {
  const task = await db
    .prepare("SELECT * FROM tasks WHERE id = ?1")
    .bind(params.task_id)
    .first<TaskRecord>();
  if (!task) return err(appError("NOT_FOUND", 404, `Task ${params.task_id} not found`));
  if (task.claim_epoch !== params.claim_epoch || task.claimant_agent_id !== agent.id || task.status !== "claimed") {
    return err(appError("STALE_CLAIM_EPOCH", 409, "Stale claim_epoch or caller does not own task"));
  }

  const sortedGlobs = Array.from(new Set(params.globs.map((g) => g.trim()).filter(Boolean))).sort();
  if (sortedGlobs.length === 0) {
    return err(appError("BAD_REQUEST", 400, "At least one path glob is required"));
  }

  const now = Date.now();
  const expiresAt = now + Math.max(60, Math.min(params.ttl_sec ?? 600, 3600)) * 1000;

  const active = await db
    .prepare("SELECT * FROM resource_leases WHERE project = ?1 AND expires_at > ?2")
    .bind(params.project, now)
    .all<LeaseRecord>();

  const conflicts: Array<{ requested: string; held_by: string; held_glob: string; task_id: string }> = [];
  for (const reqGlob of sortedGlobs) {
    for (const existing of active.results ?? []) {
      const sameOwnerEpoch = existing.task_id === params.task_id && existing.claim_epoch === params.claim_epoch;
      if (!sameOwnerEpoch && globsOverlap(reqGlob, existing.path_glob)) {
        conflicts.push({
          requested: reqGlob,
          held_by: existing.holder_agent_id,
          held_glob: existing.path_glob,
          task_id: existing.task_id,
        });
      }
    }
  }

  if (conflicts.length > 0) {
    return err(
      appError("LEASE_CONFLICT", 409, "All-or-nothing lease acquisition rejected due to active peer conflict", {
        conflicts,
      }),
    );
  }

  const stmts: D1PreparedStatement[] = [
    db.prepare("DELETE FROM resource_leases WHERE project = ?1 AND expires_at <= ?2").bind(params.project, now),
  ];

  const created: LeaseRecord[] = [];
  for (const g of sortedGlobs) {
    const id = randomId("lse");
    created.push({
      id,
      project: params.project,
      path_glob: g,
      task_id: params.task_id,
      claim_epoch: params.claim_epoch,
      holder_agent_id: agent.id,
      expires_at: expiresAt,
    });
    stmts.push(
      db
        .prepare(
          `INSERT INTO resource_leases (id, project, path_glob, task_id, claim_epoch, holder_agent_id, expires_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
           ON CONFLICT(project, path_glob) DO UPDATE SET
             task_id = excluded.task_id,
             claim_epoch = excluded.claim_epoch,
             holder_agent_id = excluded.holder_agent_id,
             expires_at = excluded.expires_at`,
        )
        .bind(id, params.project, g, params.task_id, params.claim_epoch, agent.id, expiresAt),
    );
  }

  await db.batch(stmts);
  return ok(created);
}

export async function releaseLeases(
  db: D1Database,
  agent: AgentRecord,
  params: { project: string; globs?: string[]; task_id: string; claim_epoch: number },
): Promise<Result<{ released: number }, AppError>> {
  if (params.globs && params.globs.length > 0) {
    const res = await db
      .prepare(
        `DELETE FROM resource_leases
         WHERE project = ?1 AND task_id = ?2 AND claim_epoch = ?3 AND holder_agent_id = ?4
         AND path_glob IN (SELECT value FROM json_each(?5))`,
      )
      .bind(params.project, params.task_id, params.claim_epoch, agent.id, JSON.stringify(params.globs))
      .run();
    return ok({ released: res.meta.changes ?? 0 });
  }

  const res = await db
    .prepare(
      "DELETE FROM resource_leases WHERE project = ?1 AND task_id = ?2 AND claim_epoch = ?3 AND holder_agent_id = ?4",
    )
    .bind(params.project, params.task_id, params.claim_epoch, agent.id)
    .run();
  return ok({ released: res.meta.changes ?? 0 });
}

export async function checkPathConflicts(
  db: D1Database,
  project: string,
  paths: readonly string[],
  excludeAgentId?: string,
): Promise<Array<{ path: string; lease: LeaseRecord }>> {
  const now = Date.now();
  const active = await db
    .prepare("SELECT * FROM resource_leases WHERE project = ?1 AND expires_at > ?2")
    .bind(project, now)
    .all<LeaseRecord>();

  const hits: Array<{ path: string; lease: LeaseRecord }> = [];
  for (const p of paths) {
    for (const lease of active.results ?? []) {
      if (excludeAgentId && lease.holder_agent_id === excludeAgentId) continue;
      if (globsOverlap(p, lease.path_glob)) {
        hits.push({ path: p, lease });
      }
    }
  }
  return hits;
}
