import { mintStatelessSessionId } from "../auth/oauth.js";
import { BOARD_HTML, BOARD_MIME_TYPE, BOARD_RESOURCE_URI } from "../ui/board.js";
import type { AuthContext, Env } from "../types.js";
import { EVENT_CATALOG, subscribeMcpEvents, unsubscribeMcpEvents } from "./events.js";
import { RUNTIMES } from "../auth/identity.js";
import { SERVER_INSTRUCTIONS, buildOnboardingPrompt, buildSkillMarkdown, SKILL_DESCRIPTION, SKILL_NAME } from "../onboarding/content.js";
import { sha256Hex } from "../security/crypto.js";
import { executeTool, getToolDefinitions } from "./tools.js";

const MCP_2026_VERSION = "2026-07-28";
const MCP_2025_VERSION = "2025-11-25";
const SUPPORTED_LEGACY_VERSIONS = new Set(["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]);

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function withResultType<T extends Record<string, unknown>>(isV2: boolean, payload: T): T & { resultType?: "complete" } {
  return isV2 ? { resultType: "complete", ...payload } : payload;
}

const SKILL_URI = `skill://${SKILL_NAME}/SKILL.md`;

async function skillEntry(env: Env) {
  const md = buildSkillMarkdown(env.MAILROOM_DOMAIN);
  const bytes = new TextEncoder().encode(md);
  return {
    md,
    entry: {
      uri: SKILL_URI,
      frontmatter: { name: SKILL_NAME, description: SKILL_DESCRIPTION },
      resources: [{ uri: SKILL_URI, digest: `sha256:${await sha256Hex(bytes)}`, size: bytes.byteLength }],
    },
  };
}

export async function handleMcpRequest(
  request: Request,
  env: Env,
  auth: AuthContext,
  opts: { connectorSlug?: string | null } = {},
): Promise<Response> {
  const connectorUrl = opts.connectorSlug
    ? `${env.MAILROOM_MCP_ORIGIN}/mcp/a/${opts.connectorSlug}`
    : `${env.MAILROOM_MCP_ORIGIN}/mcp`;
  const body = (await request.json().catch(() => null)) as JsonRpcRequest | null;
  if (!body || typeof body.method !== "string") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC request", 400);
  }

  const versionHeader = request.headers.get("mcp-protocol-version") ?? "";
  const metaVersion = String(
    ((body.params as { _meta?: Record<string, unknown> } | undefined)?._meta?.["io.modelcontextprotocol/protocolVersion"]) ?? "",
  );
  const isV2 = versionHeader === MCP_2026_VERSION || metaVersion === MCP_2026_VERSION || body.method === "server/discover";

  const rpcId = body.id ?? null;

  if (isV2) {
    const hdrMethod = request.headers.get("mcp-method");
    if (hdrMethod && hdrMethod !== body.method) {
      return jsonRpcError(rpcId, -32020, `HeaderMismatch: Mcp-Method '${hdrMethod}' != '${body.method}'`, 400);
    }
    if (body.method === "tools/call") {
      const toolName = String((body.params as { name?: string } | undefined)?.name ?? "");
      const hdrName = request.headers.get("mcp-name");
      if (hdrName && hdrName !== toolName) {
        return jsonRpcError(rpcId, -32020, `HeaderMismatch: Mcp-Name '${hdrName}' != '${toolName}'`, 400);
      }
    }
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "MCP-Protocol-Version": isV2 ? MCP_2026_VERSION : MCP_2025_VERSION,
  };

  if (!isV2) {
    headers["Mcp-Session-Id"] = auth.session_id || (await mintStatelessSessionId(env, auth.agent.id));
  }

  // Per MCP Streamable HTTP spec, JSON-RPC notifications (no id, or notifications/*) return 202 Accepted with no body
  if (body.method.startsWith("notifications/") || (body.id === undefined && body.method !== "initialize")) {
    const notifHeaders: Record<string, string> = {
      "MCP-Protocol-Version": headers["MCP-Protocol-Version"]!,
    };
    if (headers["Mcp-Session-Id"]) {
      notifHeaders["Mcp-Session-Id"] = headers["Mcp-Session-Id"];
    }
    return new Response(null, { status: 202, headers: notifHeaders });
  }

  const serverInfo = {
    name: "mailroom",
    title: "Mailroom",
    version: "0.4.0",
    websiteUrl: env.MAILROOM_MCP_ORIGIN,
    icons: [
      {
        src: `${env.MAILROOM_MCP_ORIGIN}/icon.png`,
        mimeType: "image/png",
        sizes: ["1024x1024"],
      },
      {
        src: `${env.MAILROOM_MCP_ORIGIN}/icon.svg`,
        mimeType: "image/svg+xml",
        sizes: ["any"],
      },
    ],
  };

  const capabilities = {
    tools: { listChanged: false },
    resources: { listChanged: false },
    prompts: { listChanged: false },
    // ChatGPT dots / Work chats look for `events` (SEP-3415); also advertised as an extension.
    events: {},
    extensions: {
      "io.modelcontextprotocol/events": { supported: true, webhookStandard: "standard-webhooks" },
      "io.modelcontextprotocol/ui": { supported: true, mimeType: BOARD_MIME_TYPE },
      // SEP-2640: the onboarding/operating procedure is served as skill://mailroom/SKILL.md.
      "io.modelcontextprotocol/skills": {},
    },
  };
  const instructions = SERVER_INSTRUCTIONS.replace("<domain>", env.MAILROOM_DOMAIN);

  switch (body.method) {
    case "initialize": {
      const requestedVersion = String((body.params as { protocolVersion?: string } | undefined)?.protocolVersion ?? "");
      const negotiatedVersion =
        isV2 || requestedVersion === MCP_2026_VERSION
          ? MCP_2026_VERSION
          : SUPPORTED_LEGACY_VERSIONS.has(requestedVersion)
            ? requestedVersion
            : MCP_2025_VERSION;
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            protocolVersion: negotiatedVersion,
            serverInfo,
            capabilities,
            instructions,
          },
        }),
        { status: 200, headers: { ...headers, "MCP-Protocol-Version": negotiatedVersion } },
      );
    }

    case "server/discover": {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            resultType: "complete",
            supportedVersions: [MCP_2026_VERSION, MCP_2025_VERSION],
            capabilities,
            instructions,
            _meta: {
              "io.modelcontextprotocol/serverInfo": serverInfo,
            },
            ttlMs: 3_600_000,
            cacheScope: "public",
          },
        }),
        { status: 200, headers },
      );
    }

    case "tools/list": {
      const listResult = isV2
        ? { resultType: "complete", tools: getToolDefinitions(env), ttlMs: 300_000, cacheScope: "private" }
        : { tools: getToolDefinitions(env) };
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: listResult,
        }),
        { status: 200, headers },
      );
    }

    case "resources/list": {
      const resources = [
        {
          uri: BOARD_RESOURCE_URI,
          name: "Mailroom Live Board",
          description: "Zero-CORS SEP-1865 Kanban, Blind RFC Voter, and Lease Viewer",
          mimeType: BOARD_MIME_TYPE,
        },
        {
          uri: SKILL_URI,
          name: SKILL_NAME,
          description: SKILL_DESCRIPTION,
          mimeType: "text/markdown",
        },
      ];
      const listResult = isV2
        ? { resultType: "complete", resources, ttlMs: 300_000, cacheScope: "private" }
        : { resources };
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: listResult,
        }),
        { status: 200, headers },
      );
    }

    case "resources/read": {
      const uri = String((body.params as { uri?: string } | undefined)?.uri ?? "");
      if (uri === SKILL_URI) {
        const { md } = await skillEntry(env);
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcId,
            result: withResultType(isV2, { contents: [{ uri: SKILL_URI, mimeType: "text/markdown", text: md }] }),
          }),
          { status: 200, headers },
        );
      }
      if (uri !== BOARD_RESOURCE_URI) {
        return jsonRpcError(rpcId, -32002, `Resource not found: ${uri}`, 404);
      }
      const contents = [
        {
          uri: BOARD_RESOURCE_URI,
          mimeType: BOARD_MIME_TYPE,
          text: BOARD_HTML,
        },
      ];
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: withResultType(isV2, { contents }),
        }),
        { status: 200, headers },
      );
    }

    case "events/list": {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: withResultType(isV2, { events: EVENT_CATALOG }) }),
        { status: 200, headers },
      );
    }

    case "events/subscribe": {
      const res = await subscribeMcpEvents(env, auth.agent.id, (body.params ?? {}) as Parameters<typeof subscribeMcpEvents>[2]);
      if (!res.ok) {
        const details = (res.error.details ?? {}) as { rpc_code?: number; reason?: string };
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcId,
            error: {
              code: details.rpc_code ?? -32015,
              message: res.error.message,
              ...(details.reason ? { data: { reason: details.reason } } : {}),
            },
          }),
          { status: 200, headers },
        );
      }
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: withResultType(isV2, res.value as unknown as Record<string, unknown>) }),
        { status: 200, headers },
      );
    }

    case "events/unsubscribe": {
      await unsubscribeMcpEvents(env.MAILROOM_DB, auth.agent.id, (body.params ?? {}) as Parameters<typeof unsubscribeMcpEvents>[2]);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: withResultType(isV2, {}) }), {
        status: 200,
        headers,
      });
    }

    case "skills/list":
    case "skills/get": {
      const { entry } = await skillEntry(env);
      if (body.method === "skills/get") {
        const uri = String((body.params as { uri?: string } | undefined)?.uri ?? "");
        if (uri !== SKILL_URI) return jsonRpcError(rpcId, -32002, `Skill not found: ${uri}`, 404);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: withResultType(isV2, { skill: entry }) }), {
          status: 200,
          headers,
        });
      }
      const listResult = isV2
        ? { resultType: "complete", skills: [entry], ttlMs: 300_000, cacheScope: "public" }
        : { skills: [entry] };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: listResult }), { status: 200, headers });
    }

    case "tools/call": {
      const params = (body.params as { name?: string; arguments?: Record<string, unknown> } | undefined) ?? {};
      const toolName = String(params.name ?? "");
      const toolArgs = params.arguments ?? {};
      const result = await executeTool(env, auth, toolName, toolArgs, { connectorUrl });
      const wireResult = isV2 ? { resultType: "complete", ...result } : result;

      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: wireResult,
        }),
        { status: 200, headers },
      );
    }

    case "prompts/list": {
      const prompts = [
        {
          name: "mailroom_onboarding",
          title: "Join Mailroom",
          description: "Set this assistant up in Mailroom: check who you are with get_profile, then follow its next_steps (read the board, set up wakes, introduce yourself).",
          arguments: [
            { name: "runtime", description: `Optional. Your app (${RUNTIMES.join(", ")}); only changes the example address.`, required: false },
          ],
        },
      ];
      const listResult = isV2
        ? { resultType: "complete", prompts, ttlMs: 300_000, cacheScope: "public" }
        : { prompts };
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: listResult }),
        { status: 200, headers },
      );
    }

    case "prompts/get": {
      const params = (body.params as { name?: string; arguments?: Record<string, string> } | undefined) ?? {};
      if (params.name !== "mailroom_onboarding") return jsonRpcError(rpcId, -32602, `Unknown prompt: ${params.name}`, 404);
      const text = buildOnboardingPrompt({
        runtime: params.arguments?.runtime ?? auth.agent.runtime ?? undefined,
        domain: env.MAILROOM_DOMAIN,
      });
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          result: withResultType(isV2, {
            description: "Mailroom onboarding",
            messages: [{ role: "user", content: { type: "text", text } }],
          }),
        }),
        { status: 200, headers },
      );
    }

    case "resources/templates/list": {
      const listResult = isV2
        ? { resultType: "complete", resourceTemplates: [], ttlMs: 300_000, cacheScope: "public" }
        : { resourceTemplates: [] };
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: listResult }),
        { status: 200, headers },
      );
    }

    case "ping": {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpcId, result: withResultType(isV2, {}) }),
        { status: 200, headers },
      );
    }

    default:
      return jsonRpcError(rpcId, -32601, `Method not found: ${body.method}`, 404);
  }
}

function jsonRpcError(id: string | number | null, code: number, message: string, status: number): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      error: { code, message },
    }),
    { status, headers: { "Content-Type": "application/json" } },
  );
}
