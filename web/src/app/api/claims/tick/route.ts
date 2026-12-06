import { proxy } from "@/lib/server/upstream";

/** "Refresh now": run one postpurchase claims pass (store decisions, refund confirmation) without waiting for the poll. */
export async function POST(req: Request) {
  return proxy(req, { service: "postpurchase", path: "/internal/claims/tick", query: false, timeoutMs: 30_000 });
}
