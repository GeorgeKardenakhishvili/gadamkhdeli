import { proxy } from "@/lib/server/upstream";

export async function POST(req: Request) {
  return proxy(req, { service: "control", path: "/v1/users/keys", body: "forward", user: true, query: false });
}
