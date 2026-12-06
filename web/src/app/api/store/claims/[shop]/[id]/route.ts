import { shopFetch } from "@/lib/server/store";

export async function GET(req: Request, ctx: RouteContext<"/api/store/claims/[shop]/[id]">) {
  const { shop, id } = await ctx.params;
  return shopFetch(req, shop, `/admin/mock/claims/${encodeURIComponent(id)}`);
}
