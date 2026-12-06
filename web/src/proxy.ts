import { NextResponse, type NextRequest } from "next/server";
import { checkApiRequest } from "@/lib/server/guard";

export function proxy(req: NextRequest) {
  const fail = checkApiRequest({
    method: req.method,
    pathname: req.nextUrl.pathname,
    host: req.headers.get("host"),
    origin: req.headers.get("origin"),
    referer: req.headers.get("referer"),
    contentType: req.headers.get("content-type"),
  });
  if (!fail) return NextResponse.next();
  return new NextResponse(JSON.stringify({ type: "about:blank", title: fail.title, status: fail.status }), {
    status: fail.status,
    headers: { "content-type": "application/problem+json" },
  });
}

export const config = { matcher: "/api/:path*" };
