export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export function defaultFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return globalThis.fetch(input, init);
}

export async function safeFetchNoRedirect(
  url: string,
  init: RequestInit = {},
  fetcher: FetchLike = defaultFetch,
): Promise<{ ok: true; response: Response } | { ok: false; reason: string; status?: number }> {
  try {
    const response = await fetcher(url, {
      ...init,
      redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) {
      return { ok: false, reason: `redirect_blocked_${response.status}`, status: response.status };
    }
    return { ok: true, response };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : "fetch_failed" };
  }
}
