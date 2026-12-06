import { proxy, rewritePurchase } from "@/lib/server/upstream";

export async function GET(req: Request) {
  return proxy(req, {
    service: "control",
    path: "/v1/purchases",
    user: true,
    extraQuery: { view: "full" },
    map: (j) => (Array.isArray(j) ? j.map(rewritePurchase) : j),
  });
}
