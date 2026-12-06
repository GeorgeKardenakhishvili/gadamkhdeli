import "server-only";
import { validUpstreamPath } from "./guard";
import { merchantShops, problem, storeConsoleHeaders } from "./upstream";

/**
 * MOCK store console proxy: each shop's DEMO_MODE `/admin/mock/claims...` routes, called with the
 * STORE_CONSOLE_TOKEN (server-side only; see storeConsoleHeaders). The browser only ever sees /api/store/claims/...
 */
const SHOP_TIMEOUT_MS = 10_000;

export type StoreAction = "accept" | "dispute";

/** Upstream JSON body for a store decision; null for an unknown action. Never forwards extra fields. */
export function storeDecisionBody(action: string, input: Record<string, unknown>): string | null {
  if (action === "accept") return "{}";
  if (action === "dispute") return JSON.stringify({ reason_ka: typeof input.reason_ka === "string" ? input.reason_ka : "" });
  return null;
}

export async function shopFetch(
  req: Request,
  shopId: string,
  path: string,
  init: { method?: "GET" | "POST"; body?: string } = {},
): Promise<Response> {
  const shop = merchantShops().find((s) => s.id === shopId);
  if (!shop) return problem(400, "უცნობი მაღაზია", shopId);
  if (!validUpstreamPath(path)) return problem(400, "არასწორი პარამეტრი", "path");
  const headers = storeConsoleHeaders(req);
  if (init.body !== undefined) headers.set("content-type", "application/json");
  let res: Response;
  try {
    res = await fetch(`${shop.url}${path}`, {
      method: init.method ?? "GET",
      headers,
      body: init.body,
      cache: "no-store",
      signal: AbortSignal.timeout(SHOP_TIMEOUT_MS),
    });
  } catch {
    return problem(502, "სერვისი მიუწვდომელია", shop.id);
  }
  return new Response(res.status === 204 ? null : await res.arrayBuffer(), {
    status: res.status,
    headers: {
      "content-type": res.headers.get("content-type") ?? "application/json",
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    },
  });
}

/** Every shop's claim inbox in parallel; one shop down does not hide the rest. */
export async function allStoreClaims(req: Request): Promise<Response> {
  const headers = storeConsoleHeaders(req);
  const shops = await Promise.all(
    merchantShops().map(async (s) => {
      try {
        const res = await fetch(`${s.url}/admin/mock/claims`, { headers, cache: "no-store", signal: AbortSignal.timeout(5000) });
        if (!res.ok) return { shop: s.id, claims: [], error: `HTTP ${res.status}` };
        return { shop: s.id, claims: await res.json(), error: null };
      } catch {
        return { shop: s.id, claims: [], error: "unreachable" };
      }
    }),
  );
  return Response.json(shops);
}
