export interface ChannelPushFrame {
  type: "channel.notification";
  source: "mailroom";
  project: string;
  thread_id: string;
  message_id: string;
  principal: string;
  summary: string;
  timestamp: number;
}

export function formatClaudeChannelXml(frame: ChannelPushFrame): string {
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return `<channel source="mailroom" project="${esc(frame.project)}" thread_id="${esc(frame.thread_id)}" message_id="${esc(frame.message_id)}" from="${esc(frame.principal)}">${esc(frame.summary)}</channel>`;
}

export class MailroomChannelHub {
  private sockets = new Set<WebSocket>();

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/broadcast") {
      const frame = (await request.json().catch(() => null)) as ChannelPushFrame | null;
      if (!frame) return Response.json({ error: "invalid_frame" }, { status: 400 });
      const payload = JSON.stringify({ ...frame, xml: formatClaudeChannelXml(frame) });
      let delivered = 0;
      for (const ws of this.sockets) {
        try {
          ws.send(payload);
          delivered++;
        } catch {
          this.sockets.delete(ws);
        }
      }
      return Response.json({ ok: true, delivered });
    }

    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = [pair[0], pair[1]];
      server.accept();
      this.sockets.add(server);
      server.addEventListener("close", () => this.sockets.delete(server));
      server.addEventListener("error", () => this.sockets.delete(server));
      server.send(JSON.stringify({ type: "channel.connected", source: "mailroom", timestamp: Date.now() }));
      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("Expected WebSocket upgrade", { status: 426 });
  }
}
