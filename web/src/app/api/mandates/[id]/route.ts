import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/mandates/[id]">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "control", path: `/v1/mandates/intent/${encodeURIComponent(id)}`, user: true });
}
