/** Pure request guards (CSRF + content type + path params). No secrets, usable from proxy.ts. */
export const PARAM_RE = /^[A-Za-z0-9_:.-]{1,80}$/;
export const MAX_MULTIPART_BYTES = 5.5 * 1024 * 1024;

export function validParam(raw: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return false;
  }
  for (const v of [raw, decoded]) {
    if (v === "." || v === ".." || !PARAM_RE.test(v)) return false;
  }
  return true;
}

/** Validate every path segment of an upstream path (decoded as well). */
export function validUpstreamPath(path: string): boolean {
  return path.split("/").filter(Boolean).every(validParam);
}

export interface GuardInput {
  method: string;
  pathname: string;
  host: string | null;
  origin: string | null;
  referer: string | null;
  contentType: string | null;
}

export interface GuardFailure {
  status: number;
  title: string;
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

/** CSRF + content-type rules for /api/** state-changing requests. Returns null when allowed. */
export function checkApiRequest(i: GuardInput): GuardFailure | null {
  if (!i.pathname.startsWith("/api/")) return null;
  if (["GET", "HEAD", "OPTIONS"].includes(i.method.toUpperCase())) return null;
  const src = i.origin ? hostOf(i.origin) : i.referer ? hostOf(i.referer) : null;
  if (!src || !i.host || src !== i.host) return { status: 403, title: "Cross-origin request rejected" };
  const ct = (i.contentType ?? "").toLowerCase();
  if (i.pathname === "/api/claims") {
    if (!ct.startsWith("multipart/form-data")) return { status: 415, title: "multipart/form-data required" };
  } else if (!ct.startsWith("application/json")) {
    // body-less POSTs (revoke, retry-payment, tamper) are sent with a JSON content type by the client too
    return { status: 415, title: "application/json required" };
  }
  return null;
}
