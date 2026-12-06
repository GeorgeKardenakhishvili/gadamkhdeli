import "server-only";
import { randomUUID } from "node:crypto";
import type { ProblemDetails } from "@/types/contracts";
import { isAllowedCheckoutUrl } from "../checkout";
import { MAX_MULTIPART_BYTES, validUpstreamPath } from "./guard";
import { DEMO_USER_ID, mintUserSession } from "./session";

export type ServiceName = "agent" | "control" | "postpurchase" | "payments" | "merchant";

const DEFAULTS: Record<ServiceName, [string, string]> = {
  agent: ["AGENT_URL", "http://localhost:8200"],
  control: ["CONTROL_URL", "http://localhost:8300"],
  payments: ["PAYMENTS_URL", "http://localhost:8500"],
  postpurchase: ["POSTPURCHASE_URL", "http://localhost:8600"],
  merchant: ["MERCHANT_URL", "http://localhost:8100"],
};

export function serviceUrl(name: ServiceName): string {
  const [env, def] = DEFAULTS[name];
  return (process.env[env] ?? def).replace(/\/$/, "");
}

export function paymentsPublicUrl(): string {
  return (process.env.PAYMENTS_PUBLIC_URL ?? "http://localhost:8500").replace(/\/$/, "");
}

/**
 * Token for calls to `service`. Control identifies each caller by its OWN token (the web's is
 * SERVICE_TOKEN_WEB, the operator console identity) and refuses the shared mesh SERVICE_TOKEN,
 * which is used for the other services. Server-only: never sent to the browser.
 */
export function serviceToken(service: ServiceName): string {
  if (service === "control") return process.env.SERVICE_TOKEN_WEB ?? "dev-web-token";
  return process.env.SERVICE_TOKEN ?? "dev-internal-token";
}

/** Header the shops' MOCK store console (/admin/mock/claims...) checks. */
export const STORE_CONSOLE_HEADER = "x-store-console-token";

/**
 * Headers for the shops' MOCK store console. It takes its own STORE_CONSOLE_TOKEN (only the web
 * server and the shops have it), not the mesh SERVICE_TOKEN. Until compose provides
 * STORE_CONSOLE_TOKEN, the legacy mesh token is sent instead so an older backend keeps working.
 * Server-only: never sent to the browser.
 */
export function storeConsoleHeaders(req: Request): Headers {
  const h = new Headers();
  h.set("x-trace-id", traceIdOf(req));
  const token = process.env.STORE_CONSOLE_TOKEN;
  if (token) h.set(STORE_CONSOLE_HEADER, token);
  else h.set("x-service-token", serviceToken("merchant"));
  return h;
}

export function traceIdOf(req: Request): string {
  return req.headers.get("x-trace-id") ?? randomUUID();
}

export function problem(status: number, title: string, detail?: string): Response {
  const body: ProblemDetails = { type: "about:blank", title, status, detail } as ProblemDetails;
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/problem+json" },
  });
}

export interface ProxyOpts {
  service: ServiceName;
  path: string;
  method?: string;
  /** mint x-user-session for this call */
  user?: boolean;
  /** forward request body: json/raw text or multipart stream */
  body?: "forward" | "none";
  /** forward the incoming query string (default true) */
  query?: boolean;
  /** extra query params */
  extraQuery?: Record<string, string>;
  /** transform JSON response */
  map?: (json: unknown) => unknown;
  /** abort the upstream call after this many ms (504). Default: no proxy-side timeout. */
  timeoutMs?: number;
}

/** POST /v1/claims is synchronous upstream (vision + firewall + control): 5-20 s live, so allow 90 s. */
export const CLAIM_FILE_TIMEOUT_MS = 90_000;

export function buildHeaders(req: Request, opts: Pick<ProxyOpts, "user" | "service">): Headers {
  const h = new Headers();
  h.set("x-service-token", serviceToken(opts.service));
  h.set("x-trace-id", traceIdOf(req));
  if (opts.user) h.set("x-user-session", mintUserSession(DEMO_USER_ID));
  return h;
}

/** Proxy a request to an upstream service. Never exposes tokens to the browser. */
export async function proxy(req: Request, opts: ProxyOpts): Promise<Response> {
  if (!validUpstreamPath(opts.path)) return problem(400, "არასწორი პარამეტრი", "path");
  const method = opts.method ?? req.method;
  const src = new URL(req.url);
  const qs = new URLSearchParams(opts.query === false ? undefined : src.search);
  for (const [k, v] of Object.entries(opts.extraQuery ?? {})) qs.set(k, v);
  const q = qs.toString();
  const url = `${serviceUrl(opts.service)}${opts.path}${q ? `?${q}` : ""}`;
  const headers = buildHeaders(req, opts);
  let body: BodyInit | undefined;
  if (opts.body === "forward" && method !== "GET" && method !== "HEAD") {
    const ct = req.headers.get("content-type");
    if (ct) headers.set("content-type", ct);
    if (ct?.startsWith("multipart/")) {
      const len = Number(req.headers.get("content-length"));
      if (!Number.isFinite(len) || len <= 0 || len > MAX_MULTIPART_BYTES) {
        return problem(413, "ფაილი ძალიან დიდია", "max 5.5 MB");
      }
      body = await req.arrayBuffer();
      if (body.byteLength > MAX_MULTIPART_BYTES) return problem(413, "ფაილი ძალიან დიდია", "max 5.5 MB");
    } else {
      body = await req.text();
    }
  }
  const ctl = new AbortController();
  const timer = opts.timeoutMs
    ? setTimeout(() => ctl.abort(new DOMException("upstream timeout", "TimeoutError")), opts.timeoutMs)
    : undefined;
  let res: Response;
  try {
    res = await fetch(url, { method, headers, body, cache: "no-store", signal: ctl.signal });
  } catch {
    if (ctl.signal.aborted) return problem(504, "სერვისმა დროულად არ უპასუხა", `${opts.service} ${opts.path}`);
    return problem(502, "სერვისი მიუწვდომელია", `${opts.service} ${opts.path}`);
  } finally {
    clearTimeout(timer);
  }
  const ct = res.headers.get("content-type") ?? "application/json";
  if (opts.map && res.ok && ct.includes("json")) {
    const json = await res.json();
    return Response.json(opts.map(json), { status: res.status });
  }
  return new Response(res.status === 204 ? null : await res.arrayBuffer(), {
    status: res.status,
    headers: { "content-type": ct },
  });
}

/** Proxy a Server-Sent-Events stream without buffering. */
export async function proxySSE(req: Request, opts: ProxyOpts): Promise<Response> {
  if (!validUpstreamPath(opts.path)) return problem(400, "არასწორი პარამეტრი", "path");
  const src = new URL(req.url);
  const q = src.search;
  const url = `${serviceUrl(opts.service)}${opts.path}${q}`;
  const headers = buildHeaders(req, opts);
  headers.set("accept", "text/event-stream");
  // EventSource reconnects send Last-Event-ID; control resumes from it (a slow subscriber is
  // dropped server-side and must be able to catch up without gaps).
  const lastId = req.headers.get("last-event-id");
  if (lastId && /^\d{1,18}$/.test(lastId)) headers.set("last-event-id", lastId);
  let res: Response;
  try {
    res = await fetch(url, {
      headers,
      signal: req.signal,
      cache: "no-store",
    });
  } catch {
    return problem(502, "სერვისი მიუწვდომელია", `${opts.service} ${opts.path}`);
  }
  if (!res.ok || !res.body) {
    return new Response(await res.text(), { status: res.status, headers: { "content-type": "application/json" } });
  }
  return new Response(res.body, {
    status: 200,
    headers: {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  });
}

/** Point MOCK checkout links at the browser-reachable payments URL. */
export function rewriteCheckoutUrl(url: string | null | undefined): string | null | undefined {
  if (!url) return url;
  const m = url.match(/\/v1\/mock\/checkout\/[^?#]+(\?[^#]*)?/);
  if (m) return `${paymentsPublicUrl()}${m[0]}`;
  return url;
}

export function rewritePurchase<T extends { checkout_url?: string | null }>(p: T): T & { checkout_url_allowed?: boolean } {
  if (!p || !p.checkout_url) return p;
  const url = rewriteCheckoutUrl(p.checkout_url);
  return { ...p, checkout_url: url, checkout_url_allowed: isAllowedCheckoutUrl(url, paymentsPublicUrl()) };
}

/** Demo merchants: MERCHANT_IDS paired positionally with MERCHANT_URLS. */
export function merchantShops(): Array<{ id: string; url: string }> {
  const ids = (process.env.MERCHANT_IDS ?? "techno,gadget,bazari").split(",").map((s) => s.trim()).filter(Boolean);
  const urls = (process.env.MERCHANT_URLS ?? "http://localhost:8101,http://localhost:8102,http://localhost:8103")
    .split(",")
    .map((s) => s.trim().replace(/\/$/, ""))
    .filter(Boolean);
  return ids.map((id, i) => ({ id, url: urls[i] })).filter((s) => !!s.url);
}
