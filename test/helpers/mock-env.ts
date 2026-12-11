import fs from "node:fs";
import path from "node:path";
import initSqlJs, { type Database as SqlJsDb } from "sql.js";
import type { Env, QueuePointerPayload } from "../../src/types.js";

let sqlPromise: ReturnType<typeof initSqlJs> | null = null;

function translateForSqlJs(sql: string, params: unknown[]): { sql: string; params: unknown[] } {
  if (/messages_fts\s+MATCH\s+\?1/i.test(sql)) {
    const rewritten = sql
      .replace(/messages_fts\s+MATCH\s+\?1/i, "(f.subject LIKE ?1 OR f.body_preview LIKE ?1)")
      .replace(/ORDER BY\s+bm25\(messages_fts\)/i, "ORDER BY m.seq DESC");
    const nextParams = [...params];
    nextParams[0] = `%${String(params[0] ?? "")}%`;
    return { sql: rewritten, params: nextParams };
  }
  return { sql, params };
}

function createMockD1(db: SqlJsDb): D1Database {
  const makePrepared = (rawSql: string, boundParams: unknown[] = []): D1PreparedStatement => {
    const execAll = <T>() => {
      const { sql, params } = translateForSqlJs(rawSql, boundParams);
      const stmt = db.prepare(sql);
      try {
        if (params.length > 0) stmt.bind(params as (string | number | null | Uint8Array)[]);
        const results: T[] = [];
        while (stmt.step()) {
          results.push(stmt.getAsObject() as T);
        }
        return {
          success: true,
          results,
          meta: { changes: db.getRowsModified(), duration: 0, last_row_id: 0, changed_db: true, size_after: 0, rows_read: results.length, rows_written: 0 },
        };
      } finally {
        stmt.free();
      }
    };

    const execRun = () => {
      const { sql, params } = translateForSqlJs(rawSql, boundParams);
      const stmt = db.prepare(sql);
      try {
        if (params.length > 0) stmt.bind(params as (string | number | null | Uint8Array)[]);
        stmt.step();
        return {
          success: true,
          results: [],
          meta: { changes: db.getRowsModified(), duration: 0, last_row_id: 0, changed_db: true, size_after: 0, rows_read: 0, rows_written: db.getRowsModified() },
        };
      } finally {
        stmt.free();
      }
    };

    return {
      bind(...values: unknown[]) {
        return makePrepared(rawSql, values);
      },
      async first<T>(colName?: string): Promise<T | null> {
        const res = execAll<Record<string, unknown>>();
        const row = res.results[0];
        if (!row) return null;
        return (colName ? row[colName] : row) as T;
      },
      async run() {
        return execRun();
      },
      async all<T>() {
        return execAll<T>();
      },
      async raw<T>() {
        const res = execAll<Record<string, unknown>>();
        return res.results.map((r) => Object.values(r)) as T[];
      },
    } as unknown as D1PreparedStatement;
  };

  return {
    prepare(sql: string) {
      return makePrepared(sql);
    },
    async batch<T>(statements: D1PreparedStatement[]) {
      const out = [];
      for (const s of statements) {
        out.push(await s.run());
      }
      return out as unknown as D1Result<T>[];
    },
    async exec(sql: string) {
      db.run(sql);
      return { count: 1, duration: 0 };
    },
  } as unknown as D1Database;
}

export interface TestHarness {
  env: Env;
  r2Store: Map<string, { data: Uint8Array; contentType: string }>;
  queued: QueuePointerPayload[];
  sentEmails: Array<Record<string, unknown>>;
}

export async function createTestEnv(overrides: Partial<Env> = {}): Promise<TestHarness> {
  if (!sqlPromise) sqlPromise = initSqlJs();
  const SQL = await sqlPromise;
  const sqlDb = new SQL.Database();

  const migDir = path.resolve("migrations");
  const migFiles = fs.readdirSync(migDir).filter((f) => f.endsWith(".sql")).sort();
  for (const mf of migFiles) {
    const migrationSql = fs
      .readFileSync(path.join(migDir, mf), "utf8")
      .replace(
        /CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5\([\s\S]*?\);/i,
        `CREATE TABLE IF NOT EXISTS messages_fts (message_id TEXT, project TEXT, principal TEXT, subject TEXT, body_preview TEXT);`,
      );
    sqlDb.run(migrationSql);
  }

  const r2Store = new Map<string, { data: Uint8Array; contentType: string }>();
  const queued: QueuePointerPayload[] = [];
  const sentEmails: Array<Record<string, unknown>> = [];

  const mockR2 = {
    async put(key: string, value: string | Uint8Array | ReadableStream<Uint8Array>, opts?: { httpMetadata?: { contentType?: string } }) {
      let bytes: Uint8Array;
      if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof Uint8Array) {
        bytes = value;
      } else {
        const reader = value.getReader();
        const chunks: Uint8Array[] = [];
        let len = 0;
        while (true) {
          const { value: v, done } = await reader.read();
          if (done || !v) break;
          chunks.push(v);
          len += v.byteLength;
        }
        bytes = new Uint8Array(len);
        let off = 0;
        for (const c of chunks) {
          bytes.set(c, off);
          off += c.byteLength;
        }
      }
      r2Store.set(key, { data: bytes, contentType: opts?.httpMetadata?.contentType ?? "application/octet-stream" });
      return null;
    },
    async get(key: string) {
      const hit = r2Store.get(key);
      if (!hit) return null;
      return {
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(hit.data);
            controller.close();
          },
        }),
        async text() {
          return new TextDecoder().decode(hit.data);
        },
        async arrayBuffer() {
          return hit.data.buffer;
        },
      };
    },
  } as unknown as R2Bucket;

  const mockQueue = {
    async send(msg: QueuePointerPayload) {
      queued.push(msg);
    },
  } as unknown as Queue<QueuePointerPayload>;

  const env: Env = {
    MAILROOM_DB: createMockD1(sqlDb),
    MAILROOM_BLOBS: mockR2,
    MAILROOM_QUEUE: mockQueue,
    EMAIL: {
      async send(msg) {
        // Mirror Cloudflare Email Service: any header outside its allowlist rejects the whole send.
        for (const name of Object.keys(msg.headers ?? {})) {
          if (!/^(in-reply-to|references|x-.+)$/i.test(name)) {
            throw new Error(`custom header '${name}' is not allowed. Only whitelisted headers and X-* headers are accepted.`);
          }
        }
        sentEmails.push(msg as Record<string, unknown>);
        return { messageId: `cf-${sentEmails.length}@example.com` };
      },
    },
    MAILROOM_DOMAIN: "example.com",
    MAILROOM_MCP_ORIGIN: "https://mcp.example.com",
    MAILROOM_MAIL_ORIGIN: "https://mail.example.com",
    MAILROOM_BUS_ADDRESS: "agents@example.com",
    MAILROOM_WAKE_ADDRESS: "wake@example.com",
    MAILROOM_OWNER_EMAIL: "owner@example.com",
    MAILROOM_OWNER_NAME: "Owner",
    MAILROOM_OWNER_TIMEZONE: "UTC",
    MAILROOM_QUIET_START_HOUR: "22",
    MAILROOM_QUIET_END_HOUR: "7",
    MAILROOM_ALLOWED_WEBHOOK_HOSTS: "api.openai.com,chatgpt.com,api.anthropic.com",
    CF_ACCESS_REQUIRED: "false",
    HMAC_SECRET: "test-hmac-secret-0123456789abcdef0123456789abcdef",
    GITHUB_WEBHOOK_SECRET: "test-gh-secret",
    BEARER_TOKENS_JSON: JSON.stringify({
      "tok-claude": { id: "agent_claude", email: "claude@example.com", name: "Claude", lab: "anthropic", rhythm: "mcp_local", min_integrity: 2 },
      "tok-dots": { id: "agent_dots", email: "dots@example.com", name: "ChatGPT Dots", lab: "openai", rhythm: "cloud_async", min_integrity: 2 },
      "tok-gemini": { id: "agent_gemini", email: "gemini@example.com", name: "Gemini Tasks", lab: "google", rhythm: "cloud_async", min_integrity: 2 },
    }),
    ...overrides,
  };

  return { env, r2Store, queued, sentEmails };
}
