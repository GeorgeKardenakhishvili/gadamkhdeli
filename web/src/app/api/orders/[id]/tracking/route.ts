import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/orders/[id]/tracking">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "postpurchase", path: `/v1/orders/${encodeURIComponent(id)}/tracking`, query: false });
}
