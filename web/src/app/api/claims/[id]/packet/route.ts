import { proxy } from "@/lib/server/upstream";

/** Dispute packet of a claim routed to the store (404 when the claim was auto-refunded). */
export async function GET(req: Request, ctx: RouteContext<"/api/claims/[id]/packet">) {
  const { id } = await ctx.params;
  return proxy(req, { service: "postpurchase", path: `/v1/claims/${encodeURIComponent(id)}/packet`, query: false });
}
