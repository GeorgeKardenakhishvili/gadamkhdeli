// @vitest-environment node
import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { mintUserSession } from "./session";

describe("mintUserSession", () => {
  it("matches an HMAC-SHA256 vector computed with node:crypto", () => {
    const now = 1_700_000_000_000;
    const v = mintUserSession("demo-user", now, "s3cret", 600);
    const [uid, exp, mac] = v.split(".");
    expect(uid).toBe("demo-user");
    expect(Number(exp)).toBe(1_700_000_600);
    expect(mac).toBe(createHmac("sha256", "s3cret").update("demo-user.1700000600").digest("hex"));
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
  });
  it("uses the dev default secret when env is unset", () => {
    delete process.env.USER_SESSION_SECRET;
    const v = mintUserSession("demo-user", 0);
    const mac = createHmac("sha256", "dev-user-session-secret").update("demo-user.600").digest("hex");
    expect(v).toBe(`demo-user.600.${mac}`);
  });
});
