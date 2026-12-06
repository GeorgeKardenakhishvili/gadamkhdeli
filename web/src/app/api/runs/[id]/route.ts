import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/runs/[id]">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "agent", path: `/v1/runs/${encodeURIComponent(id)}` });
}
