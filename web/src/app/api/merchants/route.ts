import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request) {
  return proxy(req, { service: "control", path: "/v1/merchants" });
}
