import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request, ctx: RouteContext<"/api/purchases/[id]/retry-payment">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "control", path: `/v1/purchases/${encodeURIComponent(id)}/retry-payment`, user: true, query: false });
}
