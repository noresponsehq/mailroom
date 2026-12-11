import { APP_LABELS, APPS, type Agent, type App } from "./db.js";
import type { Env } from "./env.js";

export interface SigninPage {
  clientName: string;
  agents: Agent[];
  /** An agent id, or "new". */
  preselect: string;
  draft: { name: string; slug: string; app: App };
  /** The OAuth request, carried through the form untouched, plus the signed consent token. */
  hidden: Record<string, string>;
  error?: string;
}

const esc = (v: string): string =>
  v.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);

/** The page where the owner says which assistant is connecting. Plain HTML form, no script. */
export function renderSignin(env: Env, page: SigninPage, status = 200): Response {
  const radio = (value: string, title: string, sub: string) =>
    `<label class="opt"><input type="radio" name="agent" value="${esc(value)}" required${page.preselect === value ? " checked" : ""}>` +
    `<span><b>${esc(title)}</b><small>${esc(sub)}</small></span></label>`;
  const hidden = Object.entries(page.hidden)
    .map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`)
    .join("");
  const apps = APPS.map((a) => `<option value="${a}"${a === page.draft.app ? " selected" : ""}>${APP_LABELS[a]}</option>`).join("");

  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect ${esc(page.clientName)} · Mailroom</title>
<style>
*{box-sizing:border-box}body{font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:0 auto;padding:2.5rem 1.25rem;color:#111}
h1{font-size:1.5rem;margin:0 0 1.5rem}fieldset{border:0;padding:0;margin:0;display:grid;gap:.5rem}
.opt{display:flex;gap:.75rem;align-items:center;padding:.75rem 1rem;border:1px solid #d4d6de;border-radius:10px;cursor:pointer;user-select:none}
.opt:has(input:checked){border-color:#163ce7;background:#f3f5ff}.opt b{display:block;font-weight:600}.opt small{color:#667}
.new{display:none;gap:.75rem;padding:.25rem 0 .5rem 2.6rem}.opt:has(input[value=new]:checked)+.new{display:grid}
.new label{display:grid;gap:.25rem;font-size:.875rem;color:#445}.new input,.new select{font:inherit;padding:.5rem .625rem;border:1px solid #d4d6de;border-radius:8px;width:100%}
.addr{display:flex;align-items:center;gap:.375rem}.addr span{color:#667;white-space:nowrap}
.err{margin:0 0 1rem;padding:.625rem 1rem;border-radius:8px;background:#fff0f0;color:#a00}
button{font:inherit;font-weight:600;width:100%;margin-top:1.25rem;padding:.75rem;border:0;border-radius:10px;background:#163ce7;color:#fff;cursor:pointer}
</style></head><body>
<h1>Which assistant is this ${esc(page.clientName)}?</h1>
${page.error ? `<p class="err">${esc(page.error)}</p>` : ""}
<form method="post" action="/oauth/authorize">${hidden}<fieldset>
${page.agents.map((a) => radio(a.id, a.name, `${a.slug}@${env.DOMAIN}`)).join("\n")}
${radio("new", "New assistant", "Give it its own name and address")}
<div class="new">
<label>Name<input name="name" maxlength="40" value="${esc(page.draft.name)}"></label>
<label>Address<span class="addr"><input name="slug" maxlength="30" pattern="[a-z][a-z0-9-]{1,29}" value="${esc(page.draft.slug)}"><span>@${esc(env.DOMAIN)}</span></span></label>
<label>App<select name="app">${apps}</select></label>
</div></fieldset>
<button type="submit">Connect</button></form></body></html>`;

  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      "Referrer-Policy": "no-referrer",
    },
  });
}
