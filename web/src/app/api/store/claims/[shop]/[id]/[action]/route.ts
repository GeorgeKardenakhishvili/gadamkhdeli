import { problem } from "@/lib/server/upstream";
import { shopFetch, storeDecisionBody } from "@/lib/server/store";

type Ctx = RouteContext<"/api/store/claims/[shop]/[id]/[action]">;

/** GET .../photo: the claim photo bytes (content type kept, nosniff). */
export async function GET(req: Request, ctx: Ctx) {
  const { shop, id, action } = await ctx.params;
  if (action !== "photo") return problem(404, "უცნობი მოქმედება", action);
  return shopFetch(req, shop, `/admin/mock/claims/${encodeURIComponent(id)}/photo`);
}

/** POST .../accept | .../dispute: the shop owner's decision (signed by the shop upstream). */
export async function POST(req: Request, ctx: Ctx) {
  const { shop, id, action } = await ctx.params;
  const input = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const body = storeDecisionBody(action, input && typeof input === "object" ? input : {});
  if (body === null) return problem(404, "უცნობი მოქმედება", action);
  return shopFetch(req, shop, `/admin/mock/claims/${encodeURIComponent(id)}/${action}`, { method: "POST", body });
}
