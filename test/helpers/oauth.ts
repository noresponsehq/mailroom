import worker from "../../src/index.js";
import type { Env } from "../../src/types.js";

export type PickerAnswer =
  | { agent: string }
  | { agent: "new"; new_slug: string; new_name?: string; new_lab?: string; new_runtime?: string };

const unescape = (v: string) =>
  v.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** Hidden fields of the sign-in page's form (the original OAuth params plus the consent token). */
export function hiddenFields(html: string): URLSearchParams {
  const out = new URLSearchParams();
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) out.set(unescape(m[1]!), unescape(m[2]!));
  return out;
}

/** The agent id preselected on the sign-in page, "new", or null. */
export function preselected(html: string): string | null {
  const m = html.match(/<input type="radio" name="agent" value="([^"]+)" required checked>/);
  return m ? unescape(m[1]!) : null;
}

/** Submit the sign-in page as the owner would. */
export async function submitPicker(
  env: Env,
  origin: string,
  html: string,
  answer: PickerAnswer,
  init: { headers?: Record<string, string>; handler?: (r: Request) => Promise<Response> } = {},
): Promise<Response> {
  const form = hiddenFields(html);
  for (const [k, v] of Object.entries(answer)) if (v !== undefined) form.set(k, v);
  const req = new Request(`${origin}/oauth/authorize`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...(init.headers ?? {}) },
    body: form.toString(),
  });
  return init.handler ? init.handler(req) : worker.fetch(req, env);
}
