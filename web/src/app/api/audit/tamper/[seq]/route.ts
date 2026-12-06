import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request, ctx: RouteContext<"/api/audit/tamper/[seq]">) {
  const { seq } = await ctx.params;
  return proxy(req, { service: "control", path: `/admin/mock/audit/tamper/${encodeURIComponent(seq)}`, query: false });
}
