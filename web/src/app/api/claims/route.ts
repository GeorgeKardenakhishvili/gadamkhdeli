import { validParam } from "@/lib/server/guard";
import { CLAIM_FILE_TIMEOUT_MS, problem, proxy } from "@/lib/server/upstream";

/** File a damage claim (multipart). Synchronous upstream: vision + firewall + control, hence the long timeout. */
export async function POST(req: Request) {
  return proxy(req, { service: "postpurchase", path: "/v1/claims", body: "forward", query: false, timeoutMs: CLAIM_FILE_TIMEOUT_MS });
}

/** Claims of one order (order_id is required; only that parameter is forwarded). */
export async function GET(req: Request) {
  const orderId = new URL(req.url).searchParams.get("order_id") ?? "";
  if (!validParam(orderId)) return problem(400, "არასწორი პარამეტრი", "order_id");
  return proxy(req, { service: "postpurchase", path: "/v1/claims", query: false, extraQuery: { order_id: orderId } });
}
