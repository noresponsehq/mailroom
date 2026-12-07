import { INTEGRITY, type IntegrityLevel, type SessionRecord } from "../types.js";

export async function getOrCreateSession(
  db: D1Database,
  sessionId: string,
  agentId: string,
): Promise<SessionRecord> {
  const existing = await db
    .prepare("SELECT * FROM agent_sessions WHERE session_id = ?1")
    .bind(sessionId)
    .first<SessionRecord>();
  if (existing) return existing;

  const now = Date.now();
  await db
    .prepare(
      "INSERT INTO agent_sessions (session_id, agent_id, integrity_watermark, taint_sources_json, updated_at) VALUES (?1, ?2, ?3, '[]', ?4)",
    )
    .bind(sessionId, agentId, INTEGRITY.INTERNAL_CLEAN, now)
    .run();

  return {
    session_id: sessionId,
    agent_id: agentId,
    integrity_watermark: INTEGRITY.INTERNAL_CLEAN,
    taint_sources_json: "[]",
    updated_at: now,
  };
}

export async function recordTaintRead(
  db: D1Database,
  sessionId: string,
  agentId: string,
  readItems: ReadonlyArray<{ id: string; integrity_floor: IntegrityLevel }>,
): Promise<SessionRecord> {
  const session = await getOrCreateSession(db, sessionId, agentId);
  const taintedReads = readItems.filter((item) => item.integrity_floor <= INTEGRITY.EXTERNAL_TAINTED);
  if (taintedReads.length === 0) return session;

  const existingSources: string[] = JSON.parse(session.taint_sources_json || "[]");
  const merged = Array.from(new Set([...existingSources, ...taintedReads.map((t) => t.id)])).slice(-50);
  const nextWatermark: IntegrityLevel = Math.min(session.integrity_watermark, INTEGRITY.EXTERNAL_TAINTED) as IntegrityLevel;
  const now = Date.now();

  await db
    .prepare(
      "UPDATE agent_sessions SET integrity_watermark = ?1, taint_sources_json = ?2, updated_at = ?3 WHERE session_id = ?4",
    )
    .bind(nextWatermark, JSON.stringify(merged), now, sessionId)
    .run();

  return {
    ...session,
    integrity_watermark: nextWatermark,
    taint_sources_json: JSON.stringify(merged),
    updated_at: now,
  };
}

export function computeOutboundIntegrity(session: SessionRecord): {
  integrity_floor: IntegrityLevel;
  taint_sources: string[];
} {
  const floor = Math.min(session.integrity_watermark, INTEGRITY.INTERNAL_CLEAN) as IntegrityLevel;
  const sources: string[] = JSON.parse(session.taint_sources_json || "[]");
  return {
    integrity_floor: floor,
    taint_sources: floor <= INTEGRITY.EXTERNAL_TAINTED ? sources : [],
  };
}

export function canWakeAgent(messageIntegrity: IntegrityLevel, agentMinIntegrity: IntegrityLevel): boolean {
  return messageIntegrity >= agentMinIntegrity;
}
