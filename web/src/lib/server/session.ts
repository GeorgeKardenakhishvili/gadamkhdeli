import "server-only";
import { createHmac } from "node:crypto";

export const DEMO_USER_ID = "demo-user";
export const SESSION_TTL_S = 600;

export function sessionSecret(): string {
  return process.env.USER_SESSION_SECRET ?? "dev-user-session-secret";
}

/**
 * AuthMOCK user-session header value for control:
 * `<user_id>.<expiry_unix>.<hex hmac_sha256(secret, "<user_id>.<expiry_unix>")>`.
 * SERVER ONLY (uses the session secret).
 */
export function mintUserSession(
  userId: string = DEMO_USER_ID,
  nowMs: number = Date.now(),
  secret: string = sessionSecret(),
  ttlS: number = SESSION_TTL_S,
): string {
  const expiry = Math.floor(nowMs / 1000) + ttlS;
  const base = `${userId}.${expiry}`;
  const mac = createHmac("sha256", secret).update(base).digest("hex");
  return `${base}.${mac}`;
}
