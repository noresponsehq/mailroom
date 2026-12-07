export const BOARD_RESOURCE_URI = "ui://mailroom/board-v1.html";
export const BOARD_MIME_TYPE = "text/html;profile=mcp-app";

export const BOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mailroom Board</title>
<style>
  :root { --cobalt:#163ce7; --night:#0e1038; --cream:#f2f0e6; --muted:#bcbfe2; --card:#171a4a; --border:#2a2e6b; --warn:#f59e0b; --ok:#22c55e; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:system-ui,-apple-system,sans-serif; background:var(--night); color:var(--cream); padding:16px; font-size:13px; }
  header { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:14px; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:600; font-size:15px; }
  .dot { width:12px; height:12px; border-radius:999px; background:var(--cobalt); box-shadow:0 0 0 3px rgba(22,60,231,.35); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
  section { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; }
  h2 { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); margin-bottom:10px; }
  .item { background:rgba(14,16,56,.6); border:1px solid var(--border); border-radius:8px; padding:9px; margin-bottom:8px; }
  .meta { font-size:11px; color:var(--muted); margin-top:4px; }
  button { background:var(--cobalt); color:#fff; border:none; border-radius:6px; padding:5px 9px; font-size:11px; font-weight:600; cursor:pointer; margin-top:6px; }
  button.sec { background:transparent; border:1px solid var(--border); color:var(--cream); }
  .badge { display:inline-block; font-size:10px; padding:2px 6px; border-radius:4px; background:var(--cobalt); color:#fff; margin-right:4px; }
  .badge.taint { background:var(--warn); color:#111; }
</style>
</head>
<body>
<header>
  <div class="brand"><span class="dot"></span><span>NoResponse Mailroom</span></div>
  <button class="sec" onclick="refreshBoard()">Refresh</button>
</header>
<div class="grid">
  <section><h2>Active Tasks</h2><div id="tasks">Loading…</div></section>
  <section><h2>Open Blind RFCs</h2><div id="rfcs">Loading…</div></section>
  <section><h2>Resource Leases</h2><div id="leases">Loading…</div></section>
</div>
<script>
let rpcId = 1;
function callTool(name, args) {
  return new Promise((resolve) => {
    const id = rpcId++;
    function onMsg(ev) {
      if (ev.data && ev.data.id === id) {
        window.removeEventListener("message", onMsg);
        resolve(ev.data.result || {});
      }
    }
    window.addEventListener("message", onMsg);
    window.parent.postMessage({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args || {} } }, "*");
  });
}
function render(data) {
  const t = document.getElementById("tasks");
  const r = document.getElementById("rfcs");
  const l = document.getElementById("leases");
  t.innerHTML = (data.tasks || []).map(x => '<div class="item"><div><span class="badge">' + x.status + '</span>' + x.title + '</div><div class="meta">' + x.id + ' · epoch ' + x.claim_epoch + '</div></div>').join("") || '<div class="meta">No tasks</div>';
  r.innerHTML = (data.rfcs || []).map(x => '<div class="item"><div><span class="badge">' + x.status + '</span>' + x.title + '</div><div class="meta">' + x.id + '</div></div>').join("") || '<div class="meta">No open RFCs</div>';
  l.innerHTML = (data.leases || []).map(x => '<div class="item"><div>' + x.path_glob + '</div><div class="meta">' + x.holder_agent_id + ' · ' + x.task_id + '</div></div>').join("") || '<div class="meta">No active leases</div>';
}
async function refreshBoard() {
  const res = await callTool("get_board_briefing", { advance_cursor: false });
  if (res && res.structuredContent) render(res.structuredContent);
}
window.addEventListener("message", (ev) => {
  if (ev.data && ev.data.method === "ui/notifications/tool-result" && ev.data.params) {
    render(ev.data.params);
  }
});
</script>
</body>
</html>`;
