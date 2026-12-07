import {
  authenticateRequest,
  authorizationServerMetadata,
  handleOAuthAuthorize,
  handleOAuthRegister,
  handleOAuthToken,
  protectedResourceMetadata,
  unauthorizedResponse,
} from "./auth/oauth.js";
import { slugFromPath } from "./auth/identity.js";
import { evaluatePrCoordination, postGitHubCheckRun } from "./coordination/github-checks.js";
import { MailroomChannelHub } from "./channel/hub.js";

export { MailroomChannelHub };
import { checkPathConflicts } from "./coordination/leases.js";
import { resolveExpiredRfcs } from "./coordination/rfc.js";
import { mintExecutionReceipt, reapExpiredTasksAndLeases } from "./coordination/tasks.js";
import { ingestEmailServiceEvent, isRecipientSuppressed, type CloudflareEmailEvent } from "./email/events.js";
import { handleInboundEmail } from "./email/inbound.js";
import { buildMirrorEnvelope, formatAngleId, verifyDownloadSignature } from "./email/threading.js";
import { buildAppleMobileConfig, handleJmapRequest, jmapSessionDocument } from "./jmap/jmap.js";
import { fanoutMcpEvent } from "./mcp/events.js";
import { handleMcpRequest } from "./mcp/server.js";
import { hmacVerifyHex } from "./security/crypto.js";
import { BRAND_ICON_SVG, getBrandIconPngBytes } from "./ui/brand.js";
import { buildMcpServerCard, renderLandingHtml } from "./ui/landing.js";
import { dispatchAgentWake, triggerP0Fallbacks } from "./wake/dispatcher.js";
import {
  INTEGRITY,
  type AgentRecord,
  type AttachmentRecord,
  type Env,
  type MessageRecord,
  type QueuePointerPayload,
  type ThreadRecord,
} from "./types.js";

const MAX_INLINE_ATTACH_BYTES = 15 * 1024 * 1024;
const MAX_INLINE_ATTACH_COUNT = 32;

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name",
  "Access-Control-Expose-Headers": "MCP-Protocol-Version, Mcp-Session-Id, WWW-Authenticate",
};

function withCors(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function logWorkerError(handler: string, err: unknown, extra: Record<string, unknown> = {}): void {
  const e = err instanceof Error ? err : new Error(String(err));
  console.error(JSON.stringify({
    level: "error",
    service: "mailroom",
    handler,
    error_name: e.name,
    error_message: e.message,
    stack: e.stack,
    ...extra,
  }));
}

async function handleFetchInternal(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...CORS_HEADERS, "Access-Control-Max-Age": "86400" },
      });
    }

    if (request.method === "GET" && pathname === "/") {
      const accept = request.headers.get("accept") ?? "";
      if (accept.includes("application/json") && !accept.includes("text/html")) {
        return withCors(Response.json(buildMcpServerCard(env)));
      }
      return new Response(renderLandingHtml(env), {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" },
      });
    }

    if (request.method === "GET" && (pathname === "/.well-known/mcp.json" || pathname === "/.well-known/mcp/server-card.json")) {
      return withCors(Response.json(buildMcpServerCard(env)));
    }

    if (request.method === "GET" && pathname === "/health") {
      return withCors(Response.json({ ok: true, service: "mailroom", version: "0.4.0" }));
    }

    if (request.method === "GET" && (pathname === "/icon.svg" || pathname === "/brand/icon.svg" || pathname === "/favicon.ico")) {
      return withCors(new Response(BRAND_ICON_SVG, {
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      }));
    }

    if (request.method === "GET" && (pathname === "/icon.png" || pathname === "/brand/icon.png")) {
      return withCors(new Response(getBrandIconPngBytes() as BodyInit, {
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": "public, max-age=86400",
        },
      }));
    }

    if (
      request.method === "GET" &&
      (pathname === "/.well-known/oauth-protected-resource" ||
        pathname === "/.well-known/oauth-protected-resource/mcp")
    ) {
      return withCors(Response.json(protectedResourceMetadata(env)));
    }

    if (request.method === "GET" && pathname.startsWith("/.well-known/oauth-protected-resource/mcp/a/")) {
      const resourcePath = pathname.slice("/.well-known/oauth-protected-resource".length);
      if (!slugFromPath(env, resourcePath)) return withCors(new Response("Not Found", { status: 404 }));
      return withCors(Response.json(protectedResourceMetadata(env, `${env.MAILROOM_MCP_ORIGIN}${resourcePath}`)));
    }

    if (
      request.method === "GET" &&
      (pathname === "/.well-known/oauth-authorization-server" ||
        pathname === "/.well-known/openid-configuration")
    ) {
      return withCors(Response.json(authorizationServerMetadata(env)));
    }

    if (request.method === "POST" && pathname === "/oauth/register") {
      return withCors(await handleOAuthRegister(request, env));
    }

    if ((request.method === "GET" || request.method === "POST") && pathname === "/oauth/authorize") {
      return handleOAuthAuthorize(request, env);
    }

    if (request.method === "POST" && pathname === "/oauth/token") {
      return withCors(await handleOAuthToken(request, env));
    }

    if (request.method === "GET" && pathname === "/oauth/userinfo") {
      const auth = await authenticateRequest(request, env, undefined, null);
      if (!auth) return unauthorizedResponse(env);
      return Response.json({
        sub: auth.agent.id,
        name: auth.agent.name,
        email: auth.agent.email,
        email_verified: true,
      });
    }

    if (request.method === "GET" && pathname === "/channel/ws") {
      const auth = await authenticateRequest(request, env, undefined, null);
      if (!auth) return unauthorizedResponse(env);
      if (!env.MAILROOM_CHANNEL_HUB) return new Response("Channel hub not bound", { status: 501 });
      const stub = env.MAILROOM_CHANNEL_HUB.get(env.MAILROOM_CHANNEL_HUB.idFromName("global"));
      return stub.fetch(request);
    }

    // `/mcp` (shared, identity inferred) and `/mcp/a/<agent-name>` (per-agent connector URL).
    const mcpSlug = pathname === "/mcp" || pathname.startsWith("/mcp/a/") ? slugFromPath(env, pathname) : undefined;
    if (mcpSlug !== undefined) {
      const resource = `${env.MAILROOM_MCP_ORIGIN}${pathname}`;
      if (request.method === "POST") {
        const auth = await authenticateRequest(request, env, undefined, resource);
        if (!auth) return withCors(unauthorizedResponse(env, "Authentication required", pathname));
        return withCors(await handleMcpRequest(request, env, auth, { connectorSlug: mcpSlug }));
      }
      if (request.method === "GET") {
        return withCors(new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST, DELETE, OPTIONS" } }));
      }
      if (request.method === "DELETE") {
        const auth = await authenticateRequest(request, env, undefined, resource);
        if (!auth) return withCors(unauthorizedResponse(env, "Authentication required", pathname));
        return withCors(new Response(null, { status: 204 }));
      }
    }

    if (request.method === "GET" && pathname === "/.well-known/jmap") {
      const auth = await authenticateRequest(request, env, undefined, null);
      if (!auth) return unauthorizedResponse(env);
      return Response.json(jmapSessionDocument(env));
    }

    if (request.method === "POST" && pathname === "/jmap") {
      const auth = await authenticateRequest(request, env, undefined, null);
      if (!auth) return unauthorizedResponse(env);
      return handleJmapRequest(request, env);
    }

    if (request.method === "GET" && pathname === "/profile.mobileconfig") {
      return new Response(buildAppleMobileConfig(env), {
        headers: {
          "Content-Type": "application/x-apple-aspen-config",
          "Content-Disposition": 'attachment; filename="mailroom.mobileconfig"',
        },
      });
    }

    if (request.method === "GET" && pathname.startsWith("/dl/")) {
      const attachmentId = decodeURIComponent(pathname.slice(4));
      const okSig = await verifyDownloadSignature(
        env,
        attachmentId,
        url.searchParams.get("exp"),
        url.searchParams.get("sig"),
      );
      if (!okSig) return new Response("Invalid or expired download link", { status: 403 });

      const att = await env.MAILROOM_DB.prepare("SELECT * FROM attachments WHERE id = ?1")
        .bind(attachmentId)
        .first<AttachmentRecord>();
      if (!att) return new Response("Not found", { status: 404 });

      const obj = await env.MAILROOM_BLOBS.get(att.r2_key);
      if (!obj) return new Response("Blob not found", { status: 404 });

      return new Response(obj.body, {
        headers: {
          "Content-Type": att.content_type,
          "Content-Disposition": `attachment; filename="${att.filename.replace(/["\r\n]/g, "")}"`,
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "sandbox",
        },
      });
    }

    if (request.method === "POST" && pathname === "/api/leases/check") {
      const auth = await authenticateRequest(request, env, undefined, null);
      if (!auth) return unauthorizedResponse(env);
      const body = (await request.json().catch(() => null)) as { project?: string; paths?: string[] } | null;
      if (!body?.project || !Array.isArray(body.paths)) {
        return Response.json({ error: "project and paths[] required" }, { status: 400 });
      }
      const conflicts = await checkPathConflicts(env.MAILROOM_DB, body.project, body.paths, auth.agent.id);
      return Response.json({ ok: conflicts.length === 0, conflicts }, { status: conflicts.length === 0 ? 200 : 409 });
    }

    if (request.method === "POST" && pathname === "/webhooks/email-events") {
      const event = (await request.json().catch(() => null)) as CloudflareEmailEvent | null;
      if (!event?.eventId || !event?.eventType) {
        return Response.json({ error: "eventId and eventType required" }, { status: 400 });
      }
      const result = await ingestEmailServiceEvent(env, event);
      return Response.json({ ok: true, ...result });
    }

    if (request.method === "POST" && pathname === "/webhooks/github") {
      return handleGitHubWebhook(request, env);
    }

    return new Response("Not Found", { status: 404 });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleFetchInternal(request, env);
    } catch (err) {
      const url = new URL(request.url);
      logWorkerError("fetch", err, { method: request.method, path: url.pathname });
      return Response.json(
        { error: "internal_error", message: "An unexpected error occurred. Check Workers Logs for details." },
        { status: 500 },
      );
    }
  },

  async email(message: { from: string; to: string; raw: ReadableStream<Uint8Array>; rawSize?: number }, env: Env): Promise<void> {
    try {
      await handleInboundEmail(env, message);
    } catch (err) {
      logWorkerError("email", err, { from: message.from, to: message.to });
      throw err;
    }
  },

  async queue(batch: MessageBatch<QueuePointerPayload>, env: Env): Promise<void> {
    for (const msg of batch.messages) {
      const payload = msg.body;
      try {
        if (payload.kind === "mirror_email" && payload.message_id && payload.thread_id) {
          await processMirrorJob(env, payload.message_id, payload.thread_id);
        } else if (payload.kind === "wake_agent" && payload.agent_id && payload.message_id && payload.thread_id) {
          await processWakeJob(env, payload);
        }
        msg.ack();
      } catch (err) {
        logWorkerError("queue", err, { kind: payload?.kind, idempotency_key: payload?.idempotency_key });
        msg.retry();
      }
    }
  },

  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    const now = Date.now();
    try {
      await Promise.all([
      reapExpiredTasksAndLeases(env.MAILROOM_DB, now),
      resolveExpiredRfcs(env.MAILROOM_DB, now),
      triggerP0Fallbacks(env, now),
      ]);
    } catch (err) {
      logWorkerError("scheduled", err);
    }
  },
};

async function processMirrorJob(env: Env, messageId: string, threadId: string): Promise<void> {
  if (!env.EMAIL) return;
  if (await isRecipientSuppressed(env.MAILROOM_DB, env.MAILROOM_OWNER_EMAIL)) return;

  const [msg, thread] = await Promise.all([
    env.MAILROOM_DB.prepare("SELECT * FROM messages WHERE id = ?1").bind(messageId).first<MessageRecord>(),
    env.MAILROOM_DB.prepare("SELECT * FROM threads WHERE id = ?1").bind(threadId).first<ThreadRecord>(),
  ]);
  if (!msg || !thread) return;

  const agent = msg.sender_agent_id
    ? await env.MAILROOM_DB.prepare("SELECT * FROM agents WHERE id = ?1").bind(msg.sender_agent_id).first<AgentRecord>()
    : null;

  const attIds: string[] = JSON.parse(msg.attachments_json || "[]");
  const attachments = attIds.length
    ? (
        await env.MAILROOM_DB.prepare(
          "SELECT * FROM attachments WHERE id IN (SELECT value FROM json_each(?1))",
        )
          .bind(JSON.stringify(attIds))
          .all<AttachmentRecord>()
      ).results ?? []
    : [];

  const proposal = await env.MAILROOM_DB.prepare(
    "SELECT approval_nonce FROM action_proposals WHERE message_id = ?1 AND status = 'quarantined'",
  )
    .bind(msg.id)
    .first<{ approval_nonce: string }>();

  const envelope = await buildMirrorEnvelope({
    env,
    thread,
    senderName: agent?.name ?? msg.principal,
    senderPrincipal: msg.principal,
    integrity: msg.integrity_floor,
    bodyText: msg.body_preview,
    attachments,
    approvalNonce: proposal?.approval_nonce,
  });

  const inlineAttachments: Array<{ filename: string; content: string; type: string; disposition: "attachment" }> = [];
  let totalBytes = 0;
  for (const att of attachments.slice(0, MAX_INLINE_ATTACH_COUNT)) {
    if (att.size_bytes <= MAX_INLINE_ATTACH_BYTES && totalBytes + att.size_bytes <= MAX_INLINE_ATTACH_BYTES) {
      const obj = await env.MAILROOM_BLOBS.get(att.r2_key);
      if (obj) {
        const bytes = new Uint8Array(await obj.arrayBuffer());
        let binary = "";
        for (const b of bytes) binary += String.fromCharCode(b);
        inlineAttachments.push({
          filename: att.filename,
          content: btoa(binary),
          type: att.content_type,
          disposition: "attachment",
        });
        totalBytes += att.size_bytes;
      }
    }
  }

  const sent = await env.EMAIL.send({
    ...envelope,
    ...(inlineAttachments.length > 0 ? { attachments: inlineAttachments } : {}),
  });

  if (sent && sent.messageId) {
    const cfMsgId = formatAngleId(sent.messageId);
    const refs: string[] = JSON.parse(thread.references_json || "[]");
    if (!refs.includes(cfMsgId)) refs.push(cfMsgId);
    await env.MAILROOM_DB.batch([
      env.MAILROOM_DB.prepare("UPDATE messages SET rfc_message_id = ?1 WHERE id = ?2").bind(cfMsgId, msg.id),
      env.MAILROOM_DB.prepare("UPDATE threads SET last_rfc_message_id = ?1, references_json = ?2 WHERE id = ?3").bind(
        cfMsgId,
        JSON.stringify(refs),
        thread.id,
      ),
    ]);
  }

  if (msg.integrity_floor >= INTEGRITY.INTERNAL_CLEAN) {
    // `scope=all` subscribers see every clean message; addressed delivery happens in processWakeJob.
    await fanoutMcpEvent(env, {
      name: "mailroom.message.received",
      project: msg.project,
      cursor: String(msg.seq),
      data: { thread_id: msg.thread_id, message_id: msg.id, project: msg.project, reason: "bus" },
    });
  }
}

async function processWakeJob(env: Env, payload: QueuePointerPayload): Promise<void> {
  const [agent, msg] = await Promise.all([
    env.MAILROOM_DB.prepare("SELECT * FROM agents WHERE id = ?1").bind(payload.agent_id).first<AgentRecord>(),
    env.MAILROOM_DB.prepare("SELECT * FROM messages WHERE id = ?1").bind(payload.message_id).first<MessageRecord>(),
  ]);
  if (!agent || !msg) return;

  await dispatchAgentWake(env, agent, {
    idempotency_key: payload.idempotency_key,
    thread_id: msg.thread_id,
    message_id: msg.id,
    integrity_floor: msg.integrity_floor,
    claim_epoch: payload.claim_epoch,
    summary: msg.body_preview,
    project: msg.project,
    reason: payload.reason,
  });
}

async function handleGitHubWebhook(request: Request, env: Env): Promise<Response> {
  const rawBody = await request.text();
  if (env.GITHUB_WEBHOOK_SECRET) {
    const sigHeader = request.headers.get("x-hub-signature-256") ?? "";
    const provided = sigHeader.startsWith("sha256=") ? sigHeader.slice(7) : "";
    const ok = await hmacVerifyHex(env.GITHUB_WEBHOOK_SECRET, rawBody, provided);
    if (!ok) return Response.json({ error: "invalid_signature" }, { status: 401 });
  }

  const event = request.headers.get("x-github-event") ?? "";
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawBody || "{}") as Record<string, unknown>;
  } catch {
    return Response.json({ error: "invalid_json" }, { status: 400 });
  }

  if (event === "check_run" || event === "workflow_run") {
    const run = (body.check_run ?? body.workflow_run ?? {}) as Record<string, unknown>;
    const conclusion = String(run.conclusion ?? "");
    const headSha = String(run.head_sha ?? (run.head_commit as { id?: string } | undefined)?.id ?? "");
    if (conclusion && headSha) {
      const receipt = await mintExecutionReceipt(env, {
        kind: "ci_check",
        state_hash: headSha,
        exit_code: conclusion === "success" ? 0 : 1,
        issuer: `github:${event}`,
      });
      return Response.json({ ok: true, receipt_id: receipt.id, exit_code: receipt.exit_code });
    }
  }

  if (event === "pull_request") {
    const pr = (body.pull_request ?? {}) as Record<string, unknown>;
    const repo = (body.repository ?? {}) as Record<string, unknown>;
    const project = String(repo.name ?? "general").toLowerCase();
    const changedFiles = Array.isArray(body.changed_files)
      ? (body.changed_files as string[])
      : Array.isArray(pr.changed_files_list)
        ? (pr.changed_files_list as string[])
        : [];
    const check = await evaluatePrCoordination(env, {
      project,
      pr_title: String(pr.title ?? ""),
      pr_body: String(pr.body ?? ""),
      changed_files: changedFiles,
    });
    const fullName = String(repo.full_name ?? "");
    const headSha = String((pr.head as { sha?: string } | undefined)?.sha ?? "");
    let checkRun = null;
    if (env.GITHUB_TOKEN && fullName.includes("/") && headSha) {
      const [owner, repoName] = fullName.split("/");
      checkRun = await postGitHubCheckRun(env, { owner: owner!, repo: repoName!, head_sha: headSha, result: check });
    }
    return Response.json({ ok: check.conclusion === "success", check, check_run: checkRun }, { status: check.conclusion === "success" ? 200 : 409 });
  }

  return Response.json({ ok: true, ignored: true });
}
