import { proxy, rewritePurchase } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/purchases/[id]">) {
  const { id } = await ctx.params;
  return proxy(req, {
    service: "control",
    path: `/v1/purchases/${encodeURIComponent(id)}`,
    user: true,
    extraQuery: { view: "full" },
    map: (j) => rewritePurchase(j as { checkout_url?: string | null }),
  });
}
