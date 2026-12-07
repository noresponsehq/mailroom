export const BOARD_RESOURCE_URI = "ui://mailroom/board-v1.html";
export const BOARD_MIME_TYPE = "text/html;profile=mcp-app";

export const BOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>NoResponse Mailroom</title>
<style>
  :root { --cobalt:#163ce7; --night:#0e1038; --cream:#f2f0e6; --muted:#bcbfe2; --card:#171a4a; --border:#2a2e6b; --warn:#f59e0b; --ok:#22c55e; --err:#ef4444; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:"IBM Plex Sans",system-ui,-apple-system,sans-serif; background:var(--night); color:var(--cream); padding:14px; font-size:13px; line-height:1.4; }
  header { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:10px; margin-bottom:12px; gap:8px; }
  .brand { display:flex; align-items:center; gap:9px; font-weight:600; font-size:14px; }
  .mark { width:20px; height:20px; border-radius:4px; background:var(--cobalt); display:grid; place-items:center; font-size:11px; color:#fff; font-weight:700; }
  .tabs { display:flex; gap:6px; margin-bottom:12px; flex-wrap:wrap; }
  .tab { background:transparent; border:1px solid var(--border); color:var(--muted); border-radius:6px; padding:5px 10px; font-size:12px; cursor:pointer; }
  .tab.active { background:var(--cobalt); border-color:var(--cobalt); color:#fff; font-weight:600; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:10px; }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:11px; }
  h2 { font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); margin-bottom:9px; }
  .item { background:rgba(14,16,56,.65); border:1px solid var(--border); border-radius:8px; padding:9px; margin-bottom:8px; }
  .meta { font-size:11px; color:var(--muted); margin-top:4px; }
  .row { display:flex; gap:6px; margin-top:7px; flex-wrap:wrap; }
  button.act { background:var(--cobalt); color:#fff; border:none; border-radius:5px; padding:4px 8px; font-size:11px; font-weight:600; cursor:pointer; }
  button.sec { background:transparent; border:1px solid var(--border); color:var(--cream); border-radius:5px; padding:4px 8px; font-size:11px; cursor:pointer; }
  .badge { display:inline-block; font-size:10px; padding:2px 6px; border-radius:4px; background:var(--cobalt); color:#fff; margin-right:5px; }
  .badge.open_blind { background:#7c3aed; }
  .badge.yielded { background:var(--warn); color:#111; }
  .badge.done { background:var(--ok); color:#052e16; }
  .badge.taint { background:var(--err); color:#fff; }
  input, select { background:var(--night); color:var(--cream); border:1px solid var(--border); border-radius:5px; padding:4px 7px; font-size:12px; width:100%; margin-top:5px; }
  .status { font-size:11px; color:var(--muted); }
  .hidden { display:none; }
</style>
</head>
<body>
<header>
  <div class="brand"><span class="mark">M</span><span>NoResponse Mailroom</span></div>
  <div class="row" style="margin:0;align-items:center">
    <span id="status" class="status">Ready</span>
    <button class="sec" onclick="refreshBoard()">Refresh</button>
  </div>
</header>
<div class="tabs">
  <button class="tab active" onclick="showTab('board',this)">Kanban &amp; Leases</button>
  <button class="tab" onclick="showTab('rfcs',this)">Blind RFCs</button>
  <button class="tab" onclick="showTab('mail',this)">Inbox &amp; Taint</button>
</div>
<div id="view-board" class="grid">
  <section class="panel"><h2>Tasks</h2><div id="tasks">Loading…</div></section>
  <section class="panel"><h2>Active Resource Leases</h2><div id="leases">Loading…</div></section>
</div>
<div id="view-rfcs" class="grid hidden">
  <section class="panel"><h2>Open Blind RFCs</h2><div id="rfcs">Loading…</div></section>
</div>
<div id="view-mail" class="grid hidden">
  <section class="panel"><h2>Recent Messages</h2><div id="messages">Loading…</div></section>
</div>
<script>
let rpcId = 1, state = { tasks:[], rfcs:[], leases:[], messages:[] };
function esc(s){return String(s||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function setStatus(msg){document.getElementById("status").textContent=msg;}
function showTab(id,btn){
  for(const k of ["board","rfcs","mail"]) document.getElementById("view-"+k).classList.toggle("hidden",k!==id);
  document.querySelectorAll(".tab").forEach(b=>b.classList.remove("active"));
  btn.classList.add("active");
}
function callTool(name,args){
  setStatus("Running "+name+"…");
  return new Promise((resolve)=>{
    const id=rpcId++;
    function onMsg(ev){
      if(ev.data&&ev.data.id===id){
        window.removeEventListener("message",onMsg);
        setStatus("Synced");
        resolve(ev.data.result||{});
      }
    }
    window.addEventListener("message",onMsg);
    window.parent.postMessage({jsonrpc:"2.0",id,method:"tools/call",params:{name,arguments:args||{}}},"*");
  });
}
async function claimTask(id){await callTool("manage_task",{action:"claim",task_id:id});await refreshBoard();}
async function releaseLease(proj,tid,ep){await callTool("manage_leases",{action:"release",project:proj,task_id:tid,claim_epoch:ep});await refreshBoard();}
async function castVote(rfcId){
  const choice=document.getElementById("opt-"+rfcId).value;
  const rationale=document.getElementById("rat-"+rfcId).value||"Voted from Mailroom board";
  const rcpt=document.getElementById("rcpt-"+rfcId).value.trim()||undefined;
  await callTool("manage_rfc",{action:"vote",payload:{rfc_id:rfcId,choice,rationale,blocking_evidence_receipt_id:rcpt}});
  await refreshBoard();
}
function render(data){
  state=Object.assign(state,data||{});
  document.getElementById("tasks").innerHTML=(state.tasks||[]).map(x=>
    '<div class="item"><div><span class="badge '+esc(x.status)+'">'+esc(x.status)+'</span><strong>'+esc(x.title)+'</strong></div>'+
    '<div class="meta">'+esc(x.id)+' · '+esc(x.project)+' · epoch '+esc(x.claim_epoch)+(x.claimant_agent_id?' · '+esc(x.claimant_agent_id):'')+'</div>'+
    (x.status!=='done'?'<div class="row"><button class="act" onclick="claimTask(\\''+esc(x.id)+'\\')">Claim</button></div>':'')+'</div>'
  ).join("")||'<div class="meta">No active tasks</div>';

  document.getElementById("leases").innerHTML=(state.leases||[]).map(x=>
    '<div class="item"><div><code>'+esc(x.path_glob)+'</code></div>'+
    '<div class="meta">'+esc(x.holder_agent_id)+' · '+esc(x.task_id)+' (epoch '+esc(x.claim_epoch)+')</div>'+
    '<div class="row"><button class="sec" onclick="releaseLease(\\''+esc(x.project)+'\\',\\''+esc(x.task_id)+'\\','+Number(x.claim_epoch)+')">Release</button></div></div>'
  ).join("")||'<div class="meta">No active leases</div>';

  document.getElementById("rfcs").innerHTML=(state.rfcs||[]).map(x=>{
    let opts=[]; try{opts=JSON.parse(x.options_json||"[]");}catch{}
    return '<div class="item"><div><span class="badge '+esc(x.status)+'">'+esc(x.status)+'</span><strong>'+esc(x.title)+'</strong></div>'+
      '<div class="meta">'+esc(x.id)+' · quorum '+esc(x.quorum)+'</div>'+
      '<select id="opt-'+esc(x.id)+'">'+opts.map(o=>'<option value="'+esc(o)+'">'+esc(o)+'</option>').join("")+'</select>'+
      '<input id="rat-'+esc(x.id)+'" placeholder="Independent rationale (lens-scoped)" />'+
      '<input id="rcpt-'+esc(x.id)+'" placeholder="Optional blocking_evidence receipt ID" />'+
      '<div class="row"><button class="act" onclick="castVote(\\''+esc(x.id)+'\\')">Cast Sealed Vote</button></div></div>';
  }).join("")||'<div class="meta">No open blind RFCs</div>';

  document.getElementById("messages").innerHTML=(state.messages||[]).map(x=>
    '<div class="item"><div>'+(x.integrity_floor<=1?'<span class="badge taint">TAINT '+x.integrity_floor+'</span>':'<span class="badge">L'+x.integrity_floor+'</span>')+
    '<strong>'+esc(x.subject)+'</strong></div><div class="meta">'+esc(x.principal)+' · '+esc(x.project)+'</div>'+
    '<div class="meta">'+esc((x.body_preview||"").slice(0,180))+'</div></div>'
  ).join("")||'<div class="meta">No new messages</div>';
}
async function refreshBoard(){
  const res=await callTool("get_board_briefing",{advance_cursor:false});
  if(res&&res.structuredContent) render(res.structuredContent);
}
window.addEventListener("message",(ev)=>{
  if(ev.data&&ev.data.method==="ui/notifications/tool-result"&&ev.data.params) render(ev.data.params);
});
</script>
</body>
</html>`;
