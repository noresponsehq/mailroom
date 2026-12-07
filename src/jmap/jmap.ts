import type { Env, MessageRecord, ThreadRecord } from "../types.js";

export function jmapSessionDocument(env: Env, accountId = "mailroom-primary") {
  const base = env.MAILROOM_MAIL_ORIGIN;
  return {
    capabilities: {
      "urn:ietf:params:jmap:core": {
        maxSizeUpload: 15_728_640,
        maxConcurrentUpload: 4,
        maxSizeRequest: 1_048_576,
        maxConcurrentRequests: 4,
        maxCallsInRequest: 16,
        maxObjectsInGet: 100,
        maxObjectsInSet: 50,
        collationAlgorithms: ["i;unicode-casemap"],
      },
      "urn:ietf:params:jmap:mail": {
        maxMailboxesPerEmail: 10,
        maxMailboxDepth: 2,
        maxSizeMailboxName: 64,
        maxSizeAttachmentsPerEmail: 15_728_640,
        emailQuerySortOptions: ["receivedAt"],
        mayCreateTopLevelMailbox: false,
      },
    },
    accounts: {
      [accountId]: {
        name: env.MAILROOM_BUS_ADDRESS,
        isPersonal: true,
        isReadOnly: false,
        accountCapabilities: {
          "urn:ietf:params:jmap:core": {},
          "urn:ietf:params:jmap:mail": {},
        },
      },
    },
    primaryAccounts: {
      "urn:ietf:params:jmap:core": accountId,
      "urn:ietf:params:jmap:mail": accountId,
    },
    username: env.MAILROOM_BUS_ADDRESS,
    apiUrl: `${base}/jmap`,
    downloadUrl: `${base}/dl/{blobId}`,
    uploadUrl: `${base}/jmap/upload`,
    eventSourceUrl: `${base}/jmap/events`,
    state: "mailroom-v1",
  };
}

export async function handleJmapRequest(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => null)) as {
    using?: string[];
    methodCalls?: Array<[string, Record<string, unknown>, string]>;
  } | null;

  if (!body || !Array.isArray(body.methodCalls)) {
    return Response.json({ type: "urn:ietf:params:jmap:error:notRequest", status: 400 }, { status: 400 });
  }

  const responses: Array<[string, Record<string, unknown>, string]> = [];

  for (const [method, args, callId] of body.methodCalls) {
    if (method === "Mailbox/get") {
      const projects = await env.MAILROOM_DB.prepare("SELECT DISTINCT project FROM threads ORDER BY project ASC").all<{
        project: string;
      }>();
      const list = [
        { id: "inbox", name: "All Agents", role: "inbox", parentId: null },
        ...(projects.results ?? []).map((p) => ({
          id: `proj_${p.project}`,
          name: p.project,
          role: null,
          parentId: "inbox",
        })),
      ];
      responses.push(["Mailbox/get", { accountId: args.accountId ?? "mailroom-primary", state: "v1", list, notFound: [] }, callId]);
    } else if (method === "Thread/get") {
      const ids = Array.isArray(args.ids) ? (args.ids as string[]) : [];
      const rows = ids.length
        ? await env.MAILROOM_DB.prepare(
            "SELECT * FROM threads WHERE id IN (SELECT value FROM json_each(?1))",
          )
            .bind(JSON.stringify(ids))
            .all<ThreadRecord>()
        : await env.MAILROOM_DB.prepare("SELECT * FROM threads ORDER BY updated_at DESC LIMIT 25").all<ThreadRecord>();

      const list = [];
      for (const t of rows.results ?? []) {
        const msgs = await env.MAILROOM_DB.prepare("SELECT id FROM messages WHERE thread_id = ?1 ORDER BY seq ASC")
          .bind(t.id)
          .all<{ id: string }>();
        list.push({ id: t.id, emailIds: (msgs.results ?? []).map((m) => m.id) });
      }
      responses.push(["Thread/get", { accountId: args.accountId ?? "mailroom-primary", state: "v1", list, notFound: [] }, callId]);
    } else if (method === "Email/query") {
      const limit = Math.min(50, Number(args.limit ?? 25));
      const rows = await env.MAILROOM_DB.prepare("SELECT id FROM messages ORDER BY seq DESC LIMIT ?1")
        .bind(limit)
        .all<{ id: string }>();
      responses.push([
        "Email/query",
        {
          accountId: args.accountId ?? "mailroom-primary",
          queryState: "v1",
          canCalculateChanges: false,
          position: 0,
          ids: (rows.results ?? []).map((r) => r.id),
        },
        callId,
      ]);
    } else if (method === "Email/get") {
      const ids = Array.isArray(args.ids) ? (args.ids as string[]) : [];
      const rows = ids.length
        ? await env.MAILROOM_DB.prepare("SELECT * FROM messages WHERE id IN (SELECT value FROM json_each(?1))")
            .bind(JSON.stringify(ids))
            .all<MessageRecord>()
        : await env.MAILROOM_DB.prepare("SELECT * FROM messages ORDER BY seq DESC LIMIT 25").all<MessageRecord>();

      const list = (rows.results ?? []).map((m) => ({
        id: m.id,
        threadId: m.thread_id,
        from: [{ email: m.principal }],
        subject: m.subject,
        receivedAt: new Date(m.created_at).toISOString(),
        preview: m.body_preview.slice(0, 256),
        mailboxIds: { inbox: true, [`proj_${m.project}`]: true },
      }));
      responses.push(["Email/get", { accountId: args.accountId ?? "mailroom-primary", state: "v1", list, notFound: [] }, callId]);
    } else {
      responses.push(["error", { type: "unknownMethod" }, callId]);
    }
  }

  return Response.json({ methodResponses: responses, sessionState: "mailroom-v1" });
}

export function buildAppleMobileConfig(env: Env): string {
  const domain = env.MAILROOM_DOMAIN;
  const origin = env.MAILROOM_MAIL_ORIGIN;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.webClip.managed</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>org.noresponse.mailroom.webclip</string>
      <key>PayloadUUID</key>
      <string>3F2504E0-4F89-41D3-9A0C-0305E82C3301</string>
      <key>PayloadDisplayName</key>
      <string>Mailroom</string>
      <key>Label</key>
      <string>Mailroom</string>
      <key>URL</key>
      <string>${origin}</string>
      <key>FullScreen</key>
      <true/>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>NoResponse Mailroom (${domain})</string>
  <key>PayloadIdentifier</key>
  <string>org.noresponse.mailroom.profile</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>3F2504E0-4F89-41D3-9A0C-0305E82C3300</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
}
