// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHeaders, proxy, proxySSE, serviceToken } from "./upstream";

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env.SERVICE_TOKEN;
  delete process.env.SERVICE_TOKEN_WEB;
});

describe("per-service tokens", () => {
  it("control gets the web identity token; other services get the shared mesh token", () => {
    expect(serviceToken("control")).toBe("dev-web-token");
    expect(serviceToken("agent")).toBe("dev-internal-token");
    process.env.SERVICE_TOKEN = "mesh";
    process.env.SERVICE_TOKEN_WEB = "web-id";
    expect(serviceToken("control")).toBe("web-id");
    for (const s of ["agent", "merchant", "postpurchase", "payments"] as const) expect(serviceToken(s)).toBe("mesh");
  });

  it("buildHeaders only adds a user session when asked", () => {
    const req = new Request("http://x/api/approvals");
    const h = buildHeaders(req, { service: "control" });
    expect(h.get("x-service-token")).toBe("dev-web-token");
    expect(h.get("x-user-session")).toBeNull();
    expect(buildHeaders(req, { service: "control", user: true }).get("x-user-session")).toMatch(/^demo-user\.\d+\.[0-9a-f]{64}$/);
  });

  it("proxy to control sends the web token server-side and never returns it", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json([]));
    const res = await proxy(new Request("http://x/api/approvals"), { service: "control", path: "/v1/approvals", user: true });
    const sent = f.mock.calls[0][1]?.headers as Headers;
    expect(sent.get("x-service-token")).toBe("dev-web-token");
    expect(sent.get("x-user-session")).not.toBeNull();
    expect(res.headers.get("x-service-token")).toBeNull();
  });

  it("proxySSE forwards a numeric Last-Event-ID so a dropped stream resumes without gaps", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("data: x\n\n", { status: 200 }));
    await proxySSE(new Request("http://x/api/audit/stream", { headers: { "last-event-id": "42" } }), {
      service: "control",
      path: "/v1/audit/stream",
    });
    const sent = f.mock.calls[0][1]?.headers as Headers;
    expect(sent.get("last-event-id")).toBe("42");
    expect(sent.get("accept")).toBe("text/event-stream");
    await proxySSE(new Request("http://x/api/audit/stream", { headers: { "last-event-id": "x;y" } }), {
      service: "control",
      path: "/v1/audit/stream",
    });
    expect((f.mock.calls[1][1]?.headers as Headers).get("last-event-id")).toBeNull();
  });
});
