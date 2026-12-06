import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request, ctx: RouteContext<"/api/mandates/[id]/revoke">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "control", path: `/v1/mandates/intent/${encodeURIComponent(id)}/revoke`, user: true, query: false });
}
