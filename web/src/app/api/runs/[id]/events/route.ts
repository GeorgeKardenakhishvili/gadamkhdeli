import { proxySSE } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/runs/[id]/events">) {
  const { id } = await ctx.params;
  return proxySSE(req, { service: "agent", path: `/v1/runs/${encodeURIComponent(id)}/events` });
}
