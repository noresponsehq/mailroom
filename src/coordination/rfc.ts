import { appError, err, ok, type AppError, type Result } from "../result.js";
import { randomId } from "../security/crypto.js";
import type { AgentRecord, DecisionRfcRecord, DecisionVoteRecord, Env } from "../types.js";
import { verifyExecutionReceipt } from "./tasks.js";

const DEFAULT_LENSES = ["security_diff", "perf_limits", "test_coverage"];

export async function openDecisionRfc(
  db: D1Database,
  params: {
    id?: string;
    project: string;
    thread_id?: string | null;
    title: string;
    options: string[];
    lenses?: string[];
    quorum?: number;
    deadline_sec?: number;
  },
): Promise<Result<DecisionRfcRecord, AppError>> {
  if (params.options.length < 2) {
    return err(appError("BAD_REQUEST", 400, "An RFC requires at least 2 options"));
  }
  const id = params.id ?? randomId("rfc");
  const now = Date.now();
  const deadline = now + Math.max(60, params.deadline_sec ?? 3600) * 1000;
  const lenses = params.lenses && params.lenses.length > 0 ? params.lenses : DEFAULT_LENSES;
  const quorum = Math.max(2, params.quorum ?? 2);

  await db
    .prepare(
      `INSERT INTO decision_rfcs (id, project, thread_id, title, options_json, lenses_json, status, quorum, deadline_at, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open_blind', ?7, ?8, ?9)`,
    )
    .bind(
      id,
      params.project,
      params.thread_id ?? null,
      params.title,
      JSON.stringify(params.options),
      JSON.stringify(lenses),
      quorum,
      deadline,
      now,
    )
    .run();

  const rec = await db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(id).first<DecisionRfcRecord>();
  return ok(rec!);
}

export async function castDecisionVote(
  env: Env,
  agent: AgentRecord,
  params: {
    rfc_id: string;
    choice: string;
    rationale: string;
    blocking_evidence_receipt_id?: string | null;
  },
): Promise<Result<{ rfc: DecisionRfcRecord; vote: DecisionVoteRecord }, AppError>> {
  const rfc = await env.MAILROOM_DB.prepare("SELECT * FROM decision_rfcs WHERE id = ?1")
    .bind(params.rfc_id)
    .first<DecisionRfcRecord>();
  if (!rfc) return err(appError("NOT_FOUND", 404, `RFC ${params.rfc_id} not found`));
  if (rfc.status !== "open_blind") {
    return err(appError("CONFLICT", 409, `RFC ${params.rfc_id} is already ${rfc.status}`));
  }

  const options: string[] = JSON.parse(rfc.options_json);
  if (!options.includes(params.choice)) {
    return err(appError("BAD_REQUEST", 400, `Choice '${params.choice}' is not in RFC options`));
  }

  let verifiedSentinelReceipt: string | null = null;
  if (params.blocking_evidence_receipt_id) {
    const rec = await verifyExecutionReceipt(env, params.blocking_evidence_receipt_id);
    if (!rec) {
      return err(
        appError(
          "FORBIDDEN",
          403,
          "Minority Sentinel blocking_evidence requires a valid HMAC-verified execution_receipt",
        ),
      );
    }
    verifiedSentinelReceipt = rec.id;
  }

  const existingVotes = await env.MAILROOM_DB.prepare("SELECT * FROM decision_votes WHERE rfc_id = ?1")
    .bind(rfc.id)
    .all<DecisionVoteRecord>();
  const lenses: string[] = JSON.parse(rfc.lenses_json || "[]");
  const assignedLens = lenses[(existingVotes.results?.length ?? 0) % Math.max(1, lenses.length)] ?? "general";

  const voteId = randomId("vote");
  const now = Date.now();
  await env.MAILROOM_DB.prepare(
    `INSERT INTO decision_votes
     (id, rfc_id, agent_id, lab, lens, choice, rationale, blocking_evidence_receipt_id, sealed, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)
     ON CONFLICT(rfc_id, agent_id) DO UPDATE SET
       choice = excluded.choice,
       rationale = excluded.rationale,
       blocking_evidence_receipt_id = excluded.blocking_evidence_receipt_id`,
  )
    .bind(voteId, rfc.id, agent.id, agent.lab, assignedLens, params.choice, params.rationale, verifiedSentinelReceipt, now)
    .run();

  const updatedRfc = await evaluateRfcTally(env.MAILROOM_DB, rfc.id, now);
  const savedVote = await env.MAILROOM_DB.prepare(
    "SELECT * FROM decision_votes WHERE rfc_id = ?1 AND agent_id = ?2",
  )
    .bind(rfc.id, agent.id)
    .first<DecisionVoteRecord>();

  return ok({ rfc: updatedRfc!, vote: savedVote! });
}

export async function evaluateRfcTally(
  db: D1Database,
  rfcId: string,
  now = Date.now(),
): Promise<DecisionRfcRecord | null> {
  const rfc = await db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(rfcId).first<DecisionRfcRecord>();
  if (!rfc || rfc.status !== "open_blind") return rfc;

  const votesRes = await db.prepare("SELECT * FROM decision_votes WHERE rfc_id = ?1").bind(rfcId).all<DecisionVoteRecord>();
  const votes = votesRes.results ?? [];
  const distinctLabs = new Set(votes.map((v) => v.lab.toLowerCase()));
  const reachedQuorum = distinctLabs.size >= rfc.quorum;
  const expired = now >= rfc.deadline_at;

  if (!reachedQuorum && !expired) return rfc;

  const sentinelVotes = votes.filter((v) => Boolean(v.blocking_evidence_receipt_id));
  if (sentinelVotes.length > 0) {
    await db.batch([
      db
        .prepare("UPDATE decision_rfcs SET status = 'blocked_sentinel', decided_at = ?1 WHERE id = ?2")
        .bind(now, rfcId),
      db.prepare("UPDATE decision_votes SET sealed = 0 WHERE rfc_id = ?1").bind(rfcId),
    ]);
    return db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(rfcId).first<DecisionRfcRecord>();
  }

  if (votes.length === 0 || (!reachedQuorum && expired)) {
    await db.batch([
      db
        .prepare("UPDATE decision_rfcs SET status = 'escalated_human', decided_at = ?1 WHERE id = ?2")
        .bind(now, rfcId),
      db.prepare("UPDATE decision_votes SET sealed = 0 WHERE rfc_id = ?1").bind(rfcId),
    ]);
    return db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(rfcId).first<DecisionRfcRecord>();
  }

  const counts = new Map<string, number>();
  for (const v of votes) counts.set(v.choice, (counts.get(v.choice) ?? 0) + 1);
  const ranked = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  const top = ranked[0]!;
  const second = ranked[1];

  if (second && second[1] === top[1]) {
    await db.batch([
      db
        .prepare("UPDATE decision_rfcs SET status = 'escalated_human', decided_at = ?1 WHERE id = ?2")
        .bind(now, rfcId),
      db.prepare("UPDATE decision_votes SET sealed = 0 WHERE rfc_id = ?1").bind(rfcId),
    ]);
  } else {
    await db.batch([
      db
        .prepare("UPDATE decision_rfcs SET status = 'decided', winning_option = ?1, decided_at = ?2 WHERE id = ?3")
        .bind(top[0], now, rfcId),
      db.prepare("UPDATE decision_votes SET sealed = 0 WHERE rfc_id = ?1").bind(rfcId),
    ]);
  }

  return db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(rfcId).first<DecisionRfcRecord>();
}

export async function getRfcView(
  db: D1Database,
  rfcId: string,
  viewerAgentId: string,
): Promise<{ rfc: DecisionRfcRecord; votes: Array<Partial<DecisionVoteRecord>> } | null> {
  const rfc = await db.prepare("SELECT * FROM decision_rfcs WHERE id = ?1").bind(rfcId).first<DecisionRfcRecord>();
  if (!rfc) return null;

  const votesRes = await db.prepare("SELECT * FROM decision_votes WHERE rfc_id = ?1").bind(rfcId).all<DecisionVoteRecord>();
  const votes = (votesRes.results ?? []).map((v) => {
    if (rfc.status === "open_blind" && v.sealed === 1 && v.agent_id !== viewerAgentId) {
      return {
        id: v.id,
        rfc_id: v.rfc_id,
        agent_id: v.agent_id,
        lab: v.lab,
        lens: v.lens,
        sealed: 1,
      };
    }
    return v;
  });

  return { rfc, votes };
}

export async function resolveExpiredRfcs(db: D1Database, now = Date.now()): Promise<number> {
  const open = await db
    .prepare("SELECT id FROM decision_rfcs WHERE status = 'open_blind' AND deadline_at <= ?1")
    .bind(now)
    .all<{ id: string }>();
  let resolved = 0;
  for (const row of open.results ?? []) {
    await evaluateRfcTally(db, row.id, now);
    resolved++;
  }
  return resolved;
}
