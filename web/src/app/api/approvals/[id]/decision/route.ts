import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request, ctx: RouteContext<"/api/approvals/[id]/decision">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "control", path: `/v1/approvals/${encodeURIComponent(id)}/decision`, body: "forward", user: true, query: false });
}
