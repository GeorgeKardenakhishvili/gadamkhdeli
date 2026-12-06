import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/claims/[id]">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "postpurchase", path: `/v1/claims/${encodeURIComponent(id)}`, query: false });
}
