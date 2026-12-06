import { proxySSE } from "@/lib/server/upstream";

export async function GET(req: Request) {
  return proxySSE(req, { service: "control", path: "/v1/audit/stream" });
}
