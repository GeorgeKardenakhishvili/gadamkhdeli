import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request) {
  const hasUser = new URL(req.url).searchParams.has("user_id");
  return proxy(req, { service: "control", path: "/v1/mandates/intent", user: true, extraQuery: hasUser ? {} : { user_id: "demo-user" } });
}
export async function POST(req: Request) {
  return proxy(req, { service: "control", path: "/v1/mandates/intent", body: "forward", user: true, query: false });
}
