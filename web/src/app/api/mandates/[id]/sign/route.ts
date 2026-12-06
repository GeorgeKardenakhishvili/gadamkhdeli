import { proxy } from "@/lib/server/upstream";

// D12: the dashboard always asks control to open the pre-authorisation hold when the user signs
// a buy_now mandate (control ignores it for watch mandates).
export async function POST(req: Request, ctx: RouteContext<"/api/mandates/[id]/sign">) {
  const { id } = await ctx.params;
  return proxy(req, {
    service: "control",
    path: `/v1/mandates/intent/${encodeURIComponent(id)}/sign`,
    body: "forward",
    user: true,
    query: false,
    extraQuery: { payment_hold: "true" },
  });
}
