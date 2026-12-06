import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request) {
  return proxy(req, { service: "agent", path: "/v1/chat", body: "forward", query: false });
}
