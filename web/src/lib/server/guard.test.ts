// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import { checkApiRequest, validParam, validUpstreamPath, type GuardInput } from "./guard";
import { proxy, rewritePurchase } from "./upstream";
import { isAllowedCheckoutUrl } from "../checkout";

const base: GuardInput = {
  method: "POST", pathname: "/api/chat", host: "localhost:3000",
  origin: "http://localhost:3000", referer: null, contentType: "application/json",
};

describe("path params", () => {
  it("accepts ids and rejects traversal, also after decoding", () => {
    expect(validParam("pur_123:a.b-c")).toBe(true);
    for (const bad of ["..", ".", "%2E%2E", "%2e", "a%2Fb", "", "x".repeat(81), "a b", "%zz"]) {
      expect(validParam(bad), bad).toBe(false);
    }
    expect(validUpstreamPath("/v1/purchases/abc/retry-payment")).toBe(true);
    expect(validUpstreamPath("/v1/runs/..")).toBe(false);
  });
  it("proxy answers 400 for %2E%2E without calling upstream", async () => {
    const f = vi.spyOn(globalThis, "fetch");
    const res = await proxy(new Request("http://x/api/runs/1"), { service: "agent", path: `/v1/runs/${decodeURIComponent("%2E%2E")}` });
    expect(res.status).toBe(400);
    const res2 = await proxy(new Request("http://x/api/runs/1"), { service: "agent", path: "/v1/runs/%2E%2E" });
    expect(res2.status).toBe(400);
    expect(f).not.toHaveBeenCalled();
    f.mockRestore();
  });
  it("proxy answers 413 for oversized multipart before reading", async () => {
    const f = vi.spyOn(globalThis, "fetch");
    const req = new Request("http://x/api/claims", {
      method: "POST",
      headers: { "content-type": "multipart/form-data; boundary=a", "content-length": String(6 * 1024 * 1024) },
      body: "x",
    });
    const res = await proxy(req, { service: "postpurchase", path: "/v1/claims", body: "forward", query: false });
    expect(res.status).toBe(413);
    expect(f).not.toHaveBeenCalled();
    f.mockRestore();
  });
});

describe("CSRF and content-type", () => {
  it("allows same-origin JSON and GETs", () => {
    expect(checkApiRequest(base)).toBeNull();
    expect(checkApiRequest({ ...base, method: "GET", origin: "http://evil.test", contentType: null })).toBeNull();
  });
  it("rejects cross-origin or missing origin/referer", () => {
    expect(checkApiRequest({ ...base, origin: "http://evil.test" })?.status).toBe(403);
    expect(checkApiRequest({ ...base, origin: null, referer: null })?.status).toBe(403);
  });
  it("falls back to Referer", () => {
    expect(checkApiRequest({ ...base, origin: null, referer: "http://localhost:3000/mandates" })).toBeNull();
    expect(checkApiRequest({ ...base, origin: null, referer: "http://evil.test/x" })?.status).toBe(403);
  });
  it("enforces content types, multipart only for claims", () => {
    expect(checkApiRequest({ ...base, contentType: "text/plain" })?.status).toBe(415);
    expect(checkApiRequest({ ...base, pathname: "/api/claims", contentType: "application/json" })?.status).toBe(415);
    expect(checkApiRequest({ ...base, pathname: "/api/claims", contentType: "multipart/form-data; boundary=x" })).toBeNull();
    expect(checkApiRequest({ ...base, contentType: "multipart/form-data; boundary=x" })?.status).toBe(415);
  });
});

describe("checkout url allow-list", () => {
  it("allows Flitt and the payments origin only", () => {
    expect(isAllowedCheckoutUrl("https://pay.flitt.com/merchants/x", "")).toBe(true);
    expect(isAllowedCheckoutUrl("http://localhost:8500/v1/mock/checkout/p1", "http://localhost:8500")).toBe(true);
    expect(isAllowedCheckoutUrl("https://pay.flitt.com.evil.test/x", "")).toBe(false);
    expect(isAllowedCheckoutUrl("https://evil.test/x", "http://localhost:8500")).toBe(false);
    expect(isAllowedCheckoutUrl(null, "http://localhost:8500")).toBe(false);
  });
  it("rewritePurchase flags disallowed urls", () => {
    expect(rewritePurchase({ checkout_url: "https://evil.test/x" }).checkout_url_allowed).toBe(false);
    expect(rewritePurchase({ checkout_url: "http://internal:8500/v1/mock/checkout/p1" }).checkout_url_allowed).toBe(true);
  });
});
