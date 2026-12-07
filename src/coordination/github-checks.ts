import { checkPathConflicts } from "./leases.js";
import type { DecisionRfcRecord, Env } from "../types.js";

export interface PrCoordinationResult {
  check_name: "mailroom/coordination";
  conclusion: "success" | "failure";
  summary: string;
  lease_conflicts: Array<{ path: string; held_by: string; task_id: string }>;
  unapproved_rfcs: Array<{ rfc_id: string; status: string }>;
}

const RFC_REF_RE = /\b(rfc[_-][a-z0-9_-]+)\b/gi;

export async function evaluatePrCoordination(
  env: Env,
  params: {
    project: string;
    pr_title: string;
    pr_body: string;
    changed_files: string[];
    author_agent_id?: string;
  },
): Promise<PrCoordinationResult> {
  const leaseHits = await checkPathConflicts(
    env.MAILROOM_DB,
    params.project,
    params.changed_files,
    params.author_agent_id,
  );
  const lease_conflicts = leaseHits.map((h) => ({
    path: h.path,
    held_by: h.lease.holder_agent_id,
    task_id: h.lease.task_id,
  }));

  const text = `${params.pr_title}\n${params.pr_body}`;
  const rfcIds = Array.from(new Set(Array.from(text.matchAll(RFC_REF_RE), (m) => m[1]!.toLowerCase())));

  const unapproved_rfcs: Array<{ rfc_id: string; status: string }> = [];
  for (const rfcId of rfcIds) {
    const rec = await env.MAILROOM_DB.prepare("SELECT id, status FROM decision_rfcs WHERE lower(id) = ?1")
      .bind(rfcId)
      .first<Pick<DecisionRfcRecord, "id" | "status">>();
    if (rec && rec.status !== "decided") {
      unapproved_rfcs.push({ rfc_id: rec.id, status: rec.status });
    }
  }

  const failed = lease_conflicts.length > 0 || unapproved_rfcs.length > 0;
  const parts: string[] = [];
  if (lease_conflicts.length > 0) parts.push(`${lease_conflicts.length} active lease collision(s)`);
  if (unapproved_rfcs.length > 0) parts.push(`${unapproved_rfcs.length} unapproved RFC(s)`);

  return {
    check_name: "mailroom/coordination",
    conclusion: failed ? "failure" : "success",
    summary: failed ? `Blocked: ${parts.join(" and ")}` : "All touched paths clear and referenced RFCs decided.",
    lease_conflicts,
    unapproved_rfcs,
  };
}
