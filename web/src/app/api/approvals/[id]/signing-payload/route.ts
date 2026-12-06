import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request, ctx: RouteContext<"/api/approvals/[id]/signing-payload">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "control", path: `/v1/approvals/${encodeURIComponent(id)}/signing-payload`, user: true });
}
