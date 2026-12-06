import { proxy } from "@/lib/server/upstream";

export async function GET(req: Request) {
  const hasStatus = new URL(req.url).searchParams.has("status");
  return proxy(req, { service: "control", path: "/v1/approvals", user: true, extraQuery: hasStatus ? {} : { status: "pending" } });
}
