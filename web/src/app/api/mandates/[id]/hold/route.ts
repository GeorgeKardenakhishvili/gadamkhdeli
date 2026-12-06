import { proxy, rewritePurchase } from "@/lib/server/upstream";

/** D12 pre-authorisation hold of a mandate (owner session). The MOCK hold page link is rewritten
 * to the browser-reachable payments URL and allow-listed like a checkout link. */
export async function GET(req: Request, ctx: RouteContext<"/api/mandates/[id]/hold">) {
  const { id } = await ctx.params;
  return proxy(req, {
    service: "control",
    path: `/v1/mandates/intent/${encodeURIComponent(id)}/hold`,
    user: true,
    query: false,
    map: (j) => rewritePurchase(j as { checkout_url?: string | null }),
  });
}
