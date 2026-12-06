import { validParam } from "@/lib/server/guard";
import { buildHeaders, merchantShops, problem, proxy } from "@/lib/server/upstream";

/** DEMO hooks (DEMO_MODE upstream only). Each merchant shop is a separate process. */
const MERCHANT_PATHS: Record<string, string> = {
  price: "/admin/mock/price", // {sku, amount_minor}
  delivery: "/admin/mock/delivery", // {order_id, status}
  damage: "/admin/mock/damage", // {order_id, damaged: true}
  "out-of-stock": "/admin/mock/out-of-stock", // {sku, out_of_stock: true}
  stock: "/admin/mock/stock", // {sku, stock}
  reset: "/admin/mock/reset", // {} restore seed prices + stock
};

/** Every shop's staff catalog view, fetched in parallel; one shop down does not hide the rest. */
async function allProducts(req: Request): Promise<Response> {
  const headers = buildHeaders(req, { service: "merchant" });
  const shops = await Promise.all(
    merchantShops().map(async (s) => {
      try {
        const res = await fetch(`${s.url}/admin/mock/products`, { headers, cache: "no-store", signal: AbortSignal.timeout(5000) });
        if (!res.ok) return { shop: s.id, products: [], error: `HTTP ${res.status}` };
        return { shop: s.id, products: await res.json(), error: null };
      } catch {
        return { shop: s.id, products: [], error: "unreachable" };
      }
    }),
  );
  return Response.json(shops);
}

export async function GET(req: Request, ctx: RouteContext<"/api/admin/demo/[action]">) {
  const { action } = await ctx.params;
  if (action === "products") return allProducts(req);
  if (action !== "shops") return problem(404, "უცნობი მოქმედება", action);
  return Response.json(merchantShops().map((s) => s.id));
}

export async function POST(req: Request, ctx: RouteContext<"/api/admin/demo/[action]">) {
  const { action } = await ctx.params;
  if (action === "watch-tick") {
    return proxy(req, { service: "agent", path: "/internal/watch/tick", query: false });
  }
  if (!validParam(action)) return problem(400, "არასწორი პარამეტრი", "action");
  const path = MERCHANT_PATHS[action];
  if (!path) return problem(404, "უცნობი მოქმედება", action);
  const { shop, ...body } = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const target = merchantShops().find((s) => s.id === shop);
  if (!target) return problem(400, "უცნობი მაღაზია", String(shop));
  const headers = buildHeaders(req, { service: "merchant" });
  headers.set("content-type", "application/json");
  try {
    const res = await fetch(`${target.url}${path}`, { method: "POST", headers, body: JSON.stringify(body), cache: "no-store" });
    return new Response(res.status === 204 ? null : await res.arrayBuffer(), {
      status: res.status,
      headers: { "content-type": res.headers.get("content-type") ?? "application/json" },
    });
  } catch {
    return problem(502, "სერვისი მიუწვდომელია", target.id);
  }
}
