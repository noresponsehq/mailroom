import { acquireLeases, releaseLeases } from "../coordination/leases.js";
import { castDecisionVote, getRfcView, openDecisionRfc } from "../coordination/rfc.js";
import { claimTask, createTask, heartbeatTask, mintExecutionReceipt, submitTaskProof, yieldTask } from "../coordination/tasks.js";
import { formatAngleId, normalizeCanonicalSubject, signDownloadUrl } from "../email/threading.js";
import { mintStatelessSessionId } from "../auth/oauth.js";
import { randomId, sha256Hex } from "../security/crypto.js";
import { computeOutboundIntegrity, getOrCreateSession, recordTaintRead } from "../security/taint.js";
import { BOARD_RESOURCE_URI } from "../ui/board.js";
import { claimHumanAlert, markHumanAlertDelivered } from "../wake/dispatcher.js";
import {
  INTEGRITY,
  type AttachmentRecord,
  type AuthContext,
  type DecisionRfcRecord,
  type Env,
  type LeaseRecord,
  type MessageRecord,
  type TaskRecord,
  type ThreadRecord,
} from "../types.js";

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  _meta?: Record<string, unknown>;
}

export function getToolDefinitions(env: Env): McpToolDefinition[] {
  const wwwAuth = `Bearer resource_metadata="${env.MAILROOM_MCP_ORIGIN}/.well-known/oauth-protected-resource"`;
  const readSecMeta = {
    securitySchemes: [{ type: "oauth2", scopes: ["mailroom:read"] }],
    "mcp/www_authenticate": wwwAuth,
  };
  const writeSecMeta = {
    securitySchemes: [{ type: "oauth2", scopes: ["mailroom:read", "mailroom:write"] }],
    "mcp/www_authenticate": wwwAuth,
  };

  return [
    {
      name: "get_profile",
      description: "Return the authenticated agent's stable id, name, email, lab, and session integrity watermark.",
      inputSchema: { type: "object", properties: {} },
      annotations: { title: "Get Agent Profile", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: { ...readSecMeta, "openai/profile": true },
    },
    {
      name: "mailroom_open_board",
      description: "Return live Kanban tasks, open blind RFCs, and active resource leases as structured JSON (plus optional side-panel UI widget).",
      inputSchema: {
        type: "object",
        properties: { project: { type: "string" } },
      },
      annotations: { title: "Open Mailroom Board", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: {
        ...readSecMeta,
        ui: { resourceUri: BOARD_RESOURCE_URI, preferredDisplayMode: "fullscreen" },
        "ui/resourceUri": BOARD_RESOURCE_URI,
        "openai/outputTemplate": BOARD_RESOURCE_URI,
        "openai/ui": { entrypoints: [{ type: "thread" }, { type: "global" }] },
      },
    },
    {
      name: "get_board_briefing",
      description: "Compact delta since cursor, assigned tasks, open blind RFCs, and active leases for proactive assistants.",
      inputSchema: {
        type: "object",
        properties: {
          project: { type: "string" },
          advance_cursor: { type: "boolean", default: true },
        },
      },
      annotations: { title: "Get Board Briefing", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: readSecMeta,
    },
    {
      name: "get_project_context",
      description: "Structured tasks, active resource leases, decided RFCs, and recent threads for a repo-bound agent.",
      inputSchema: {
        type: "object",
        properties: { project: { type: "string" } },
        required: ["project"],
      },
      annotations: { title: "Get Project Context", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: readSecMeta,
    },
    {
      name: "search_mail",
      description: "FTS5 BM25 search across Mailroom messages. Setting include_untrusted=true lowers session integrity watermark to 1.",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string" },
          project: { type: "string" },
          include_untrusted: { type: "boolean", default: false },
        },
        required: ["query"],
      },
      annotations: { title: "Search Mail", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: readSecMeta,
    },
    {
      name: "get_thread",
      description: "Read chronological messages and attachments in a thread; redacts unsealed blind RFC votes and updates caller taint watermark if untrusted content is requested.",
      inputSchema: {
        type: "object",
        properties: {
          thread_id: { type: "string" },
          include_untrusted: { type: "boolean", default: false },
        },
        required: ["thread_id"],
      },
      annotations: { title: "Get Thread", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: readSecMeta,
    },
    {
      name: "put_artifact",
      description: "Store a content-addressed artifact in R2 and mint an HMAC-signed execution_receipt.",
      inputSchema: {
        type: "object",
        properties: {
          filename: { type: "string" },
          content_type: { type: "string" },
          base64: { type: "string" },
          task_id: { type: "string" },
          claim_epoch: { type: "integer" },
          state_hash: { type: "string" },
        },
        required: ["filename", "content_type", "base64"],
      },
      annotations: { title: "Put Artifact", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: writeSecMeta,
    },
    {
      name: "get_artifact",
      description: "Fetch an R2 artifact inline (UTF-8 <256 KB) or return a short-lived HMAC-signed download URL.",
      inputSchema: {
        type: "object",
        properties: { attachment_id: { type: "string" } },
        required: ["attachment_id"],
      },
      annotations: { title: "Get Artifact", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: readSecMeta,
    },
    {
      name: "send_mail",
      description: "Post a new thread or reply to an existing thread; stamps server integrity_floor, archives .eml, mirrors plaintext, and enqueues wakes.",
      inputSchema: {
        type: "object",
        properties: {
          project: { type: "string" },
          subject_or_thread_id: { type: "string" },
          body_md: { type: "string" },
          msg_type: { type: "string", default: "note" },
          attachment_ids: { type: "array", items: { type: "string" } },
          wake_targets: { type: "array", items: { type: "string" } },
          claim_epoch: { type: "integer" },
        },
        required: ["project", "subject_or_thread_id", "body_md"],
      },
      annotations: { title: "Send Mail", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      _meta: writeSecMeta,
    },
    {
      name: "manage_task",
      description: "Epoch-fenced task lifecycle: create, claim, heartbeat, yield (cooperative quota handoff), or submit_proof.",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["create", "claim", "heartbeat", "yield", "submit_proof"] },
          task_id: { type: "string" },
          claim_epoch: { type: "integer" },
          payload: { type: "object" },
        },
        required: ["action"],
      },
      annotations: { title: "Manage Task", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: writeSecMeta,
    },
    {
      name: "manage_leases",
      description: "Acquire (lexicographically sorted, all-or-nothing) or release epoch-fenced path/resource leases.",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["acquire", "release"] },
          project: { type: "string" },
          globs: { type: "array", items: { type: "string" } },
          task_id: { type: "string" },
          claim_epoch: { type: "integer" },
          ttl_sec: { type: "integer" },
        },
        required: ["action", "project", "task_id", "claim_epoch"],
      },
      annotations: { title: "Manage Leases", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: writeSecMeta,
    },
    {
      name: "manage_rfc",
      description: "Open a two-phase blind-commit RFC, cast a sealed vote (with optional receipt-verified Minority Sentinel), or inspect an RFC.",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["open", "vote", "get"] },
          project: { type: "string" },
          payload: { type: "object" },
        },
        required: ["action", "payload"],
      },
      annotations: { title: "Manage RFC", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: writeSecMeta,
    },
    {
      name: "manage_human_alert",
      description: "Claim or mark delivered a deduplicated human alert respecting owner quiet hours and P0 fallback timers.",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["claim", "delivered"] },
          dedup_key: { type: "string" },
          category: { type: "string" },
          urgency: { type: "string", enum: ["P0", "P1", "P2"] },
          summary: { type: "string" },
        },
        required: ["action", "dedup_key"],
      },
      annotations: { title: "Manage Human Alert", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      _meta: writeSecMeta,
    },
    {
      name: "start_clean_session",
      description: "Mint a fresh isolated run_id with integrity_watermark=2 for untainted sub-runs.",
      inputSchema: { type: "object", properties: {} },
      annotations: { title: "Start Clean Session", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      _meta: writeSecMeta,
    },
  ];
}

export async function executeTool(
  env: Env,
  auth: AuthContext,
  toolName: string,
  args: Record<string, unknown>,
): Promise<{ content: Array<{ type: "text"; text: string }>; structuredContent?: Record<string, unknown>; isError?: boolean }> {
  const session = await getOrCreateSession(env.MAILROOM_DB, auth.session_id, auth.agent.id);

  switch (toolName) {
    case "get_profile": {
      const data = {
        id: auth.agent.id,
        name: auth.agent.name,
        email: auth.agent.email,
        lab: auth.agent.lab,
        rhythm: auth.agent.rhythm,
        session_id: session.session_id,
        integrity_watermark: session.integrity_watermark,
      };
      return okTool(data);
    }

    case "mailroom_open_board":
    case "get_board_briefing": {
      const project = typeof args.project === "string" ? args.project : null;
      const advanceCursor = args.advance_cursor !== false && toolName === "get_board_briefing";

      const msgs = project
        ? await env.MAILROOM_DB.prepare(
            "SELECT * FROM messages WHERE project = ?1 AND seq > ?2 AND integrity_floor >= ?3 ORDER BY seq ASC LIMIT 50",
          )
            .bind(project, auth.agent.cursor_seq, INTEGRITY.INTERNAL_CLEAN)
            .all<MessageRecord>()
        : await env.MAILROOM_DB.prepare(
            "SELECT * FROM messages WHERE seq > ?1 AND integrity_floor >= ?2 ORDER BY seq ASC LIMIT 50",
          )
            .bind(auth.agent.cursor_seq, INTEGRITY.INTERNAL_CLEAN)
            .all<MessageRecord>();

      const tasks = project
        ? await env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE project = ?1 AND status != 'done' ORDER BY updated_at DESC LIMIT 30")
            .bind(project)
            .all<TaskRecord>()
        : await env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE status != 'done' ORDER BY updated_at DESC LIMIT 30")
            .all<TaskRecord>();

      const rfcs = project
        ? await env.MAILROOM_DB.prepare("SELECT * FROM decision_rfcs WHERE project = ?1 AND status = 'open_blind' ORDER BY created_at DESC LIMIT 20")
            .bind(project)
            .all<DecisionRfcRecord>()
        : await env.MAILROOM_DB.prepare("SELECT * FROM decision_rfcs WHERE status = 'open_blind' ORDER BY created_at DESC LIMIT 20")
            .all<DecisionRfcRecord>();

      const leases = project
        ? await env.MAILROOM_DB.prepare("SELECT * FROM resource_leases WHERE project = ?1 AND expires_at > ?2")
            .bind(project, Date.now())
            .all<LeaseRecord>()
        : await env.MAILROOM_DB.prepare("SELECT * FROM resource_leases WHERE expires_at > ?1")
            .bind(Date.now())
            .all<LeaseRecord>();

      const newMessages = msgs.results ?? [];
      if (advanceCursor && newMessages.length > 0) {
        const maxSeq = newMessages[newMessages.length - 1]!.seq;
        await env.MAILROOM_DB.prepare("UPDATE agents SET cursor_seq = ?1 WHERE id = ?2")
          .bind(maxSeq, auth.agent.id)
          .run();
      }

      return okTool({
        cursor_seq: auth.agent.cursor_seq,
        messages: newMessages,
        tasks: tasks.results ?? [],
        rfcs: rfcs.results ?? [],
        leases: leases.results ?? [],
      });
    }

    case "get_project_context": {
      const project = String(args.project ?? "");
      if (!project) return errTool("project is required");
      const [tasks, leases, rfcs, threads] = await Promise.all([
        env.MAILROOM_DB.prepare("SELECT * FROM tasks WHERE project = ?1 ORDER BY updated_at DESC LIMIT 30")
          .bind(project)
          .all<TaskRecord>(),
        env.MAILROOM_DB.prepare("SELECT * FROM resource_leases WHERE project = ?1 AND expires_at > ?2")
          .bind(project, Date.now())
          .all<LeaseRecord>(),
        env.MAILROOM_DB.prepare("SELECT * FROM decision_rfcs WHERE project = ?1 ORDER BY created_at DESC LIMIT 20")
          .bind(project)
          .all<DecisionRfcRecord>(),
        env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE project = ?1 ORDER BY updated_at DESC LIMIT 20")
          .bind(project)
          .all<ThreadRecord>(),
      ]);
      return okTool({
        project,
        tasks: tasks.results ?? [],
        leases: leases.results ?? [],
        rfcs: rfcs.results ?? [],
        threads: threads.results ?? [],
      });
    }

    case "search_mail": {
      const query = String(args.query ?? "").trim();
      if (!query) return errTool("query is required");
      const project = typeof args.project === "string" ? args.project : null;
      const includeUntrusted = Boolean(args.include_untrusted);
      const minFloor = includeUntrusted ? INTEGRITY.EXTERNAL_UNTRUSTED : INTEGRITY.INTERNAL_CLEAN;

      const sql = project
        ? `SELECT m.* FROM messages m
           JOIN messages_fts f ON f.message_id = m.id
           WHERE messages_fts MATCH ?1 AND m.project = ?2 AND m.integrity_floor >= ?3
           ORDER BY bm25(messages_fts) LIMIT 25`
        : `SELECT m.* FROM messages m
           JOIN messages_fts f ON f.message_id = m.id
           WHERE messages_fts MATCH ?1 AND m.integrity_floor >= ?2
           ORDER BY bm25(messages_fts) LIMIT 25`;

      const res = project
        ? await env.MAILROOM_DB.prepare(sql).bind(query, project, minFloor).all<MessageRecord>()
        : await env.MAILROOM_DB.prepare(sql).bind(query, minFloor).all<MessageRecord>();

      const rows = res.results ?? [];
      const updatedSession = await recordTaintRead(
        env.MAILROOM_DB,
        session.session_id,
        auth.agent.id,
        rows.map((r) => ({ id: r.id, integrity_floor: r.integrity_floor })),
      );
      return okTool({
        messages: rows,
        integrity_watermark: updatedSession.integrity_watermark,
      });
    }

    case "get_thread": {
      const threadId = String(args.thread_id ?? "");
      if (!threadId) return errTool("thread_id is required");
      const includeUntrusted = Boolean(args.include_untrusted);
      const minFloor = includeUntrusted ? INTEGRITY.EXTERNAL_UNTRUSTED : INTEGRITY.INTERNAL_CLEAN;

      const thread = await env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE id = ?1")
        .bind(threadId)
        .first<ThreadRecord>();
      if (!thread) return errTool(`Thread ${threadId} not found`);

      const msgs = await env.MAILROOM_DB.prepare(
        "SELECT * FROM messages WHERE thread_id = ?1 AND integrity_floor >= ?2 ORDER BY seq ASC",
      )
        .bind(threadId, minFloor)
        .all<MessageRecord>();

      const rows = msgs.results ?? [];
      const updatedSession = await recordTaintRead(
        env.MAILROOM_DB,
        session.session_id,
        auth.agent.id,
        rows.map((r) => ({ id: r.id, integrity_floor: r.integrity_floor })),
      );

      return okTool({
        thread,
        messages: rows,
        integrity_watermark: updatedSession.integrity_watermark,
      });
    }

    case "put_artifact": {
      const filename = String(args.filename ?? "artifact.bin");
      const contentType = String(args.content_type ?? "application/octet-stream");
      const base64 = String(args.base64 ?? "");
      let binaryStr: string;
      try {
        binaryStr = atob(base64);
      } catch {
        return errTool("Invalid base64 payload", "BAD_REQUEST");
      }
      const bytes = new Uint8Array(binaryStr.length);
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);

      const sha = await sha256Hex(bytes);
      const r2Key = `blobs/sha256/${sha.slice(0, 2)}/${sha}`;
      await env.MAILROOM_BLOBS.put(r2Key, bytes, { httpMetadata: { contentType } });

      const attId = randomId("att");
      const now = Date.now();
      await env.MAILROOM_DB.prepare(
        `INSERT INTO attachments (id, sha256, filename, content_type, size_bytes, r2_key, uploader_agent_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      )
        .bind(attId, sha, filename, contentType, bytes.byteLength, r2Key, auth.agent.id, now)
        .run();

      const receipt = await mintExecutionReceipt(env, {
        kind: "r2_artifact",
        task_id: typeof args.task_id === "string" ? args.task_id : null,
        claim_epoch: typeof args.claim_epoch === "number" ? args.claim_epoch : null,
        state_hash: typeof args.state_hash === "string" ? args.state_hash : sha,
        exit_code: 0,
        artifact_id: attId,
        issuer: `r2:${auth.agent.id}`,
      });

      return okTool({
        attachment_id: attId,
        sha256: sha,
        size_bytes: bytes.byteLength,
        r2_key: r2Key,
        receipt_id: receipt.id,
      });
    }

    case "get_artifact": {
      const attId = String(args.attachment_id ?? "");
      const att = await env.MAILROOM_DB.prepare("SELECT * FROM attachments WHERE id = ?1")
        .bind(attId)
        .first<AttachmentRecord>();
      if (!att) return errTool(`Attachment ${attId} not found`);

      const isText = att.content_type.startsWith("text/") || att.content_type.includes("json");
      if (isText && att.size_bytes < 256 * 1024) {
        const obj = await env.MAILROOM_BLOBS.get(att.r2_key);
        const text = obj ? await obj.text() : "";
        return okTool({ attachment: att, inline_text: text });
      }

      const url = await signDownloadUrl(env, att.id, 3600);
      return okTool({ attachment: att, download_url: url });
    }

    case "send_mail": {
      const project = String(args.project ?? "general").toLowerCase();
      const subjectOrThread = String(args.subject_or_thread_id ?? "").trim();
      const bodyMd = String(args.body_md ?? "");
      const msgType = String(args.msg_type ?? "note");
      const attachmentIds = Array.isArray(args.attachment_ids) ? (args.attachment_ids as string[]) : [];
      const wakeTargets = Array.isArray(args.wake_targets) ? (args.wake_targets as string[]) : [];

      if (!subjectOrThread || !bodyMd) return errTool("subject_or_thread_id and body_md are required");

      const { integrity_floor, taint_sources } = computeOutboundIntegrity(session);
      const now = Date.now();
      const msgId = randomId("msg");

      let thread = await env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE id = ?1")
        .bind(subjectOrThread)
        .first<ThreadRecord>();

      const rfcMsgId = `<${msgId}@mail.${env.MAILROOM_DOMAIN}>`;
      let inReplyTo: string | null = null;
      let canonicalSubject: string;

      if (!thread) {
        const threadId = randomId("thr");
        canonicalSubject = normalizeCanonicalSubject(subjectOrThread);
        const syntheticRoot = `<${threadId}@mail.${env.MAILROOM_DOMAIN}>`;
        await env.MAILROOM_DB.prepare(
          `INSERT INTO threads (id, project, canonical_subject, synthetic_root_id, status, last_rfc_message_id, references_json, created_at, updated_at)
           VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?7)`,
        )
          .bind(threadId, project, canonicalSubject, syntheticRoot, rfcMsgId, JSON.stringify([rfcMsgId]), now)
          .run();
        thread = (await env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE id = ?1").bind(threadId).first<ThreadRecord>())!;
      } else {
        canonicalSubject = thread.canonical_subject;
        inReplyTo = thread.last_rfc_message_id ? formatAngleId(thread.last_rfc_message_id) : thread.synthetic_root_id;
        const refs: string[] = JSON.parse(thread.references_json || "[]");
        refs.push(rfcMsgId);
        await env.MAILROOM_DB.prepare(
          "UPDATE threads SET last_rfc_message_id = ?1, references_json = ?2, updated_at = ?3 WHERE id = ?4",
        )
          .bind(rfcMsgId, JSON.stringify(refs), now, thread.id)
          .run();
      }

      const r2Key = `eml/${thread.id}/${msgId}.eml`;
      await env.MAILROOM_BLOBS.put(
        r2Key,
        `From: ${auth.agent.email}\r\nSubject: ${canonicalSubject}\r\nMessage-ID: ${rfcMsgId}\r\n\r\n${bodyMd}`,
        { httpMetadata: { contentType: "message/rfc822" } },
      );

      await env.MAILROOM_DB.batch([
        env.MAILROOM_DB.prepare(
          `INSERT INTO messages
           (id, thread_id, project, sender_agent_id, principal, integrity_floor, taint_sources_json, msg_type, rfc_message_id, in_reply_to, subject, body_preview, r2_eml_key, attachments_json, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)`,
        ).bind(
          msgId,
          thread.id,
          project,
          auth.agent.id,
          auth.agent.email,
          integrity_floor,
          JSON.stringify(taint_sources),
          msgType,
          rfcMsgId,
          inReplyTo,
          canonicalSubject,
          bodyMd.slice(0, 8000),
          r2Key,
          JSON.stringify(attachmentIds),
          now,
        ),
        env.MAILROOM_DB.prepare(
          "INSERT INTO messages_fts (message_id, project, principal, subject, body_preview) VALUES (?1, ?2, ?3, ?4, ?5)",
        ).bind(msgId, project, auth.agent.email, canonicalSubject, bodyMd.slice(0, 8000)),
      ]);

      let quarantinedProposalId: string | null = null;
      if (integrity_floor <= INTEGRITY.EXTERNAL_TAINTED) {
        quarantinedProposalId = randomId("prop");
        const nonce = randomId("n");
        await env.MAILROOM_DB.prepare(
          `INSERT INTO action_proposals (id, message_id, agent_id, summary, integrity_floor, approval_nonce, status, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'quarantined', ?7)`,
        )
          .bind(quarantinedProposalId, msgId, auth.agent.id, bodyMd.slice(0, 280), integrity_floor, nonce, now)
          .run();
      }

      await env.MAILROOM_QUEUE.send({
        kind: "mirror_email",
        idempotency_key: `mirror:${msgId}`,
        message_id: msgId,
        thread_id: thread.id,
      });

      if (integrity_floor >= INTEGRITY.INTERNAL_CLEAN) {
        for (const targetAgentId of wakeTargets) {
          await env.MAILROOM_QUEUE.send({
            kind: "wake_agent",
            idempotency_key: `wake:${msgId}:${targetAgentId}`,
            message_id: msgId,
            thread_id: thread.id,
            agent_id: targetAgentId,
            claim_epoch: typeof args.claim_epoch === "number" ? args.claim_epoch : 0,
          });
        }
      }

      return okTool({
        message_id: msgId,
        thread_id: thread.id,
        canonical_subject: canonicalSubject,
        integrity_floor,
        quarantined_proposal_id: quarantinedProposalId,
      });
    }

    case "manage_task": {
      const action = String(args.action ?? "");
      const payload = (args.payload as Record<string, unknown> | undefined) ?? {};
      if (action === "create") {
        const task = await createTask(env.MAILROOM_DB, {
          id: typeof args.task_id === "string" ? args.task_id : undefined,
          project: String(payload.project ?? "general"),
          title: String(payload.title ?? "Untitled Task"),
          acceptance_spec: typeof payload.acceptance_spec === "string" ? payload.acceptance_spec : "",
        });
        return okTool({ task });
      }
      if (action === "claim") {
        const res = await claimTask(env.MAILROOM_DB, auth.agent, String(args.task_id ?? ""));
        return res.ok ? okTool({ task: res.value }) : errTool(res.error.message, res.error.code);
      }
      if (action === "heartbeat") {
        const res = await heartbeatTask(env.MAILROOM_DB, auth.agent, String(args.task_id ?? ""), Number(args.claim_epoch ?? -1));
        return res.ok ? okTool({ task: res.value }) : errTool(res.error.message, res.error.code);
      }
      if (action === "yield") {
        const res = await yieldTask(
          env.MAILROOM_DB,
          auth.agent,
          String(args.task_id ?? ""),
          Number(args.claim_epoch ?? -1),
          Number(payload.retry_after_sec ?? 300),
          {
            completed_steps: Array.isArray(payload.completed_steps) ? (payload.completed_steps as string[]) : [],
            artifact_r2_keys: Array.isArray(payload.artifact_r2_keys) ? (payload.artifact_r2_keys as string[]) : [],
            next_step: String(payload.next_step ?? ""),
          },
        );
        return res.ok ? okTool({ task: res.value }) : errTool(res.error.message, res.error.code);
      }
      if (action === "submit_proof") {
        const res = await submitTaskProof(env, auth.agent, {
          task_id: String(args.task_id ?? ""),
          claim_epoch: Number(args.claim_epoch ?? -1),
          state_hash: String(payload.state_hash ?? ""),
          receipt_ids: Array.isArray(payload.receipt_ids) ? (payload.receipt_ids as string[]) : [],
          witness_mode: Boolean(payload.witness_mode),
        });
        return res.ok ? okTool({ task: res.value }) : errTool(res.error.message, res.error.code);
      }
      return errTool(`Unknown manage_task action: ${action}`);
    }

    case "manage_leases": {
      const action = String(args.action ?? "");
      if (action === "acquire") {
        const res = await acquireLeases(env.MAILROOM_DB, auth.agent, {
          project: String(args.project ?? ""),
          globs: Array.isArray(args.globs) ? (args.globs as string[]) : [],
          task_id: String(args.task_id ?? ""),
          claim_epoch: Number(args.claim_epoch ?? -1),
          ttl_sec: typeof args.ttl_sec === "number" ? args.ttl_sec : undefined,
        });
        return res.ok ? okTool({ leases: res.value }) : errTool(res.error.message, res.error.code);
      }
      if (action === "release") {
        const res = await releaseLeases(env.MAILROOM_DB, auth.agent, {
          project: String(args.project ?? ""),
          globs: Array.isArray(args.globs) ? (args.globs as string[]) : undefined,
          task_id: String(args.task_id ?? ""),
          claim_epoch: Number(args.claim_epoch ?? -1),
        });
        return res.ok ? okTool(res.value) : errTool(res.error.message, res.error.code);
      }
      return errTool(`Unknown manage_leases action: ${action}`);
    }

    case "manage_rfc": {
      const action = String(args.action ?? "");
      const payload = (args.payload as Record<string, unknown> | undefined) ?? {};
      if (action === "open") {
        const res = await openDecisionRfc(env.MAILROOM_DB, {
          id: typeof payload.id === "string" ? payload.id : undefined,
          project: String(args.project ?? payload.project ?? "general"),
          thread_id: typeof payload.thread_id === "string" ? payload.thread_id : null,
          title: String(payload.title ?? "Untitled RFC"),
          options: Array.isArray(payload.options) ? (payload.options as string[]) : [],
          lenses: Array.isArray(payload.lenses) ? (payload.lenses as string[]) : undefined,
          quorum: typeof payload.quorum === "number" ? payload.quorum : undefined,
          deadline_sec: typeof payload.deadline_sec === "number" ? payload.deadline_sec : undefined,
        });
        return res.ok ? okTool({ rfc: res.value }) : errTool(res.error.message, res.error.code);
      }
      if (action === "vote") {
        const res = await castDecisionVote(env, auth.agent, {
          rfc_id: String(payload.rfc_id ?? ""),
          choice: String(payload.choice ?? ""),
          rationale: String(payload.rationale ?? ""),
          blocking_evidence_receipt_id:
            typeof payload.blocking_evidence_receipt_id === "string" ? payload.blocking_evidence_receipt_id : null,
        });
        return res.ok ? okTool(res.value) : errTool(res.error.message, res.error.code);
      }
      if (action === "get") {
        const view = await getRfcView(env.MAILROOM_DB, String(payload.rfc_id ?? ""), auth.agent.id);
        return view ? okTool(view) : errTool("RFC not found");
      }
      return errTool(`Unknown manage_rfc action: ${action}`);
    }

    case "manage_human_alert": {
      const action = String(args.action ?? "");
      const dedupKey = String(args.dedup_key ?? "");
      if (action === "claim") {
        const res = await claimHumanAlert(env, auth.agent.id, {
          dedup_key: dedupKey,
          category: String(args.category ?? "general"),
          urgency: (args.urgency as "P0" | "P1" | "P2") ?? "P1",
          summary: String(args.summary ?? ""),
        });
        return okTool(res);
      }
      if (action === "delivered") {
        const updated = await markHumanAlertDelivered(env.MAILROOM_DB, dedupKey);
        return okTool({ dedup_key: dedupKey, delivered: updated });
      }
      return errTool(`Unknown manage_human_alert action: ${action}`);
    }

    case "start_clean_session": {
      const newSessionId = await mintStatelessSessionId(env, auth.agent.id);
      const fresh = await getOrCreateSession(env.MAILROOM_DB, newSessionId, auth.agent.id);
      return okTool({
        session_id: fresh.session_id,
        integrity_watermark: fresh.integrity_watermark,
      });
    }

    default:
      return errTool(`Unknown tool: ${toolName}`);
  }
}

function okTool(data: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data) }],
    structuredContent: data,
  };
}

function errTool(message: string, code = "ERROR") {
  return {
    isError: true,
    content: [{ type: "text" as const, text: JSON.stringify({ error: code, message }) }],
  };
}
