const MAX_D1_PARAMS = 90;

export function chunkedStatements<T>(
  db: D1Database,
  rows: readonly T[],
  paramsPerRow: number,
  buildStatement: (chunk: readonly T[]) => { sql: string; params: unknown[] },
): D1PreparedStatement[] {
  if (rows.length === 0) return [];
  const rowsPerChunk = Math.max(1, Math.floor(MAX_D1_PARAMS / Math.max(1, paramsPerRow)));
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < rows.length; i += rowsPerChunk) {
    const chunk = rows.slice(i, i + rowsPerChunk);
    const { sql, params } = buildStatement(chunk);
    if (params.length > 100) {
      throw new Error(`D1 bound parameter limit exceeded: ${params.length}`);
    }
    stmts.push(db.prepare(sql).bind(...params));
  }
  return stmts;
}

export async function queryByJsonIds<T>(
  db: D1Database,
  table: string,
  idColumn: string,
  ids: readonly string[],
  selectColumns = "*",
): Promise<T[]> {
  if (ids.length === 0) return [];
  if (!/^[a-zA-Z0-9_]+$/.test(table) || !/^[a-zA-Z0-9_]+$/.test(idColumn)) {
    throw new Error("Invalid SQL identifier");
  }
  const sql = `SELECT ${selectColumns} FROM ${table} WHERE ${idColumn} IN (SELECT value FROM json_each(?1))`;
  const res = await db.prepare(sql).bind(JSON.stringify(ids)).all<T>();
  return res.results ?? [];
}

export function assertNoExplicitTx(sql: string): void {
  if (/\b(BEGIN|COMMIT|ROLLBACK)\b/i.test(sql)) {
    throw new Error("D1 forbids interactive SQL BEGIN/COMMIT/ROLLBACK; use env.MAILROOM_DB.batch()");
  }
}
