// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { CLAIM_FILE_TIMEOUT_MS, STORE_CONSOLE_HEADER, proxy } from "./upstream";
import { allStoreClaims, shopFetch, storeDecisionBody } from "./store";
import { POST as fileClaim } from "@/app/api/claims/route";

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  delete process.env.SERVICE_TOKEN;
  delete process.env.SERVICE_TOKEN_WEB;
  delete process.env.STORE_CONSOLE_TOKEN;
});

const req = (url = "http://x/api/store/claims") => new Request(url);

describe("store console proxy (MOCK shops)", () => {
  it("sends STORE_CONSOLE_TOKEN (not the mesh or web token) server-side and never returns it", async () => {
    process.env.SERVICE_TOKEN = "mesh";
    process.env.SERVICE_TOKEN_WEB = "web-id";
    process.env.STORE_CONSOLE_TOKEN = "store-console";
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ ok: 1 }));
    const res = await shopFetch(req(), "techno", "/admin/mock/claims/sc_1");
    const [url, init] = f.mock.calls[0];
    expect(String(url)).toBe("http://localhost:8101/admin/mock/claims/sc_1");
    const sent = init?.headers as Headers;
    expect(sent.get(STORE_CONSOLE_HEADER)).toBe("store-console");
    expect(sent.get("x-service-token")).toBeNull();
    expect(res.headers.get(STORE_CONSOLE_HEADER)).toBeNull();
    expect(res.headers.get("x-service-token")).toBeNull();
    expect(res.status).toBe(200);
    await allStoreClaims(req());
    expect((f.mock.calls[1][1]?.headers as Headers).get(STORE_CONSOLE_HEADER)).toBe("store-console");
  });

  it("falls back to the mesh token only while STORE_CONSOLE_TOKEN is not configured", async () => {
    process.env.SERVICE_TOKEN = "mesh";
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json([]));
    await shopFetch(req(), "techno", "/admin/mock/claims");
    const sent = f.mock.calls[0][1]?.headers as Headers;
    expect(sent.get("x-service-token")).toBe("mesh");
    expect(sent.get(STORE_CONSOLE_HEADER)).toBeNull();
  });

  it("rejects unknown shops and path traversal before any fetch", async () => {
    const f = vi.spyOn(globalThis, "fetch");
    expect((await shopFetch(req(), "evil", "/admin/mock/claims")).status).toBe(400);
    expect((await shopFetch(req(), "techno", "/admin/mock/claims/..")).status).toBe(400);
    expect(f).not.toHaveBeenCalled();
  });

  it("proxies photo bytes keeping the content type and adding nosniff", async () => {
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47]);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(png, { headers: { "content-type": "image/png" } }));
    const res = await shopFetch(req(), "gadget", "/admin/mock/claims/sc_1/photo");
    expect(res.headers.get("content-type")).toBe("image/png");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(png);
  });

  it("passes upstream 409/422 through and maps network errors to 502", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json({ title: "x" }, { status: 409 })).mockRejectedValueOnce(new Error("down"));
    expect((await shopFetch(req(), "techno", "/admin/mock/claims/a/accept", { method: "POST", body: "{}" })).status).toBe(409);
    expect((await shopFetch(req(), "techno", "/admin/mock/claims")).status).toBe(502);
  });

  it("fans out across shops; one shop down does not hide the rest", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (u) =>
      String(u).includes(":8102") ? Promise.reject(new Error("down")) : Response.json([{ store_claim_id: `sc-${String(u).slice(17, 21)}` }]),
    );
    const out = await (await allStoreClaims(req())).json();
    expect(out.map((s: { shop: string }) => s.shop)).toEqual(["techno", "gadget", "bazari"]);
    expect(out[1].error).toBe("unreachable");
    expect(out[0].claims).toHaveLength(1);
  });

  it("builds decision bodies: accept is {}, dispute forwards only reason_ka", () => {
    expect(storeDecisionBody("accept", { reason_ka: "x", evil: 1 })).toBe("{}");
    expect(storeDecisionBody("dispute", { reason_ka: "ფოტო სხვა ნივთია", status: "accepted" })).toBe(JSON.stringify({ reason_ka: "ფოტო სხვა ნივთია" }));
    expect(storeDecisionBody("dispute", { reason_ka: 5 })).toBe(JSON.stringify({ reason_ka: "" }));
    expect(storeDecisionBody("delete", {})).toBeNull();
  });
});

describe("claim filing proxy timeout", () => {
  it("allows at least 60 s for the synchronous vision + firewall + control call", () => {
    expect(CLAIM_FILE_TIMEOUT_MS).toBeGreaterThanOrEqual(60_000);
  });

  it("aborts after timeoutMs with 504, not before", async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (_u, init) =>
        new Promise((_resolve, reject) => {
          signal = init?.signal ?? undefined;
          signal?.addEventListener("abort", () => reject(signal?.reason));
        }),
    );
    const p = proxy(req("http://x/api/claims"), { service: "postpurchase", path: "/v1/claims", timeoutMs: 1000 });
    await vi.advanceTimersByTimeAsync(999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect((await p).status).toBe(504);
  });

  it("the /api/claims POST route forwards multipart with the mesh token and the long timeout", async () => {
    vi.useFakeTimers();
    process.env.SERVICE_TOKEN = "mesh";
    let signal: AbortSignal | undefined;
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(
      (_u, init) =>
        new Promise((_resolve, reject) => {
          signal = init?.signal ?? undefined;
          signal?.addEventListener("abort", () => reject(signal?.reason));
        }),
    );
    const body = "--b\r\nContent-Disposition: form-data; name=\"order_id\"\r\n\r\no1\r\n--b--\r\n";
    const p = fileClaim(
      new Request("http://x/api/claims", {
        method: "POST",
        body,
        headers: { "content-type": "multipart/form-data; boundary=b", "content-length": String(body.length) },
      }),
    );
    await vi.advanceTimersByTimeAsync(59_000);
    expect(signal?.aborted).toBe(false);
    const [url, init] = f.mock.calls[0];
    expect(String(url)).toBe("http://localhost:8600/v1/claims");
    expect((init?.headers as Headers).get("x-service-token")).toBe("mesh");
    expect((init?.headers as Headers).get("content-type")).toContain("multipart/form-data");
    await vi.advanceTimersByTimeAsync(CLAIM_FILE_TIMEOUT_MS);
    expect((await p).status).toBe(504);
  });
});
