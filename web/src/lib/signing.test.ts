// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import { decideFlow, formatCountdown, secondsLeft, signIntentFlow, withSigner, type FlowApi } from "./flows";
import { b64url, mockSigner, publicJwk, signCanonical, webCryptoSigner } from "./signing";

function unb64url(s: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
}

describe("canonical signing glue", () => {
  it("signs exactly the canonical bytes (verifies with the public key)", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const canonical = '{"a":1,"b":"ზ"}';
    const sig = await signCanonical(pair.privateKey, canonical);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, pair.publicKey, unb64url(sig), new TextEncoder().encode(canonical));
    expect(ok).toBe(true);
    const tampered = await crypto.subtle.verify({ name: "Ed25519" }, pair.publicKey, unb64url(sig), new TextEncoder().encode('{"a":2,"b":"ზ"}'));
    expect(tampered).toBe(false);
  });
  it("private key is non-extractable and public JWK is OKP/Ed25519", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    await expect(crypto.subtle.exportKey("jwk", pair.privateKey)).rejects.toThrow();
    const jwk = publicJwk(await crypto.subtle.exportKey("jwk", pair.publicKey));
    expect(jwk).toMatchObject({ kty: "OKP", crv: "Ed25519" });
    expect(jwk.x).toMatch(/^[A-Za-z0-9_-]+$/);
  });
  it("b64url has no padding", () => {
    expect(b64url(new Uint8Array([251, 255]))).toBe("-_8");
  });
});

describe("flows", () => {
  const payload = { approval_id: "a1", decided_at: "2026-01-01T00:00:00Z", decision: "approved" };
  const canonical = JSON.stringify(payload);

  it("approval decision signs the canonical and uses decided_at from the payload", async () => {
    const signed: string[] = [];
    const signer = { kind: "webcrypto" as const, sign: async (p: { canonical: string }) => (signed.push(p.canonical), { key_id: "k1", signature: "sig" }) };
    const api = {
      approvalPayload: vi.fn().mockResolvedValue({ payload, canonical }),
      decide: vi.fn().mockResolvedValue({}),
    } as unknown as FlowApi;
    await decideFlow(api, signer, "a1", "approved");
    expect(signed).toEqual([canonical]);
    expect(api.decide).toHaveBeenCalledWith("a1", { decided_at: "2026-01-01T00:00:00Z", decision: "approved", key_id: "k1", signature: "sig" });
  });

  it("intent signing posts the signature for the canonical", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const api = {
      intentPayload: vi.fn().mockResolvedValue({ payload: {}, canonical: "{}" }),
      signIntent: vi.fn().mockResolvedValue({}),
    } as unknown as FlowApi;
    await signIntentFlow(api, webCryptoSigner(pair.privateKey, "kid"), "m1");
    const [id, sig] = (api.signIntent as ReturnType<typeof vi.fn>).mock.calls[0];
    expect(id).toBe("m1");
    expect(sig.key_id).toBe("kid");
    expect(await crypto.subtle.verify({ name: "Ed25519" }, pair.publicKey, unb64url(sig.signature), new TextEncoder().encode("{}"))).toBe(true);
  });

  it("mock signer delegates to dev/sign with the payload", async () => {
    const post = vi.fn().mockResolvedValue({ signature: "s", key_id: "mock-key" });
    const s = mockSigner(post);
    expect(s.kind).toBe("mock");
    expect(await s.sign({ payload: { x: 1 }, canonical: "{}" })).toEqual({ key_id: "mock-key", signature: "s" });
    expect(post).toHaveBeenCalledWith({ x: 1 });
  });

  it("countdown helpers", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(secondsLeft("2026-01-01T00:02:05Z", now)).toBe(125);
    expect(secondsLeft("2025-12-31T00:00:00Z", now)).toBe(0);
    expect(formatCountdown(125)).toBe("2:05");
  });
});

describe("withSigner (control forgot our key)", () => {
  const unknownKey = Object.assign(new Error("Signing key not registered"), {
    body: { type: "https://gadamkhdeli.ge/problems/unknown-signing-key" },
  });
  const signer = { kind: "mock" as const, sign: vi.fn() };

  it("re-registers once and retries on unknown-signing-key", async () => {
    const forget = vi.fn(async () => {});
    const action = vi.fn().mockRejectedValueOnce(unknownKey).mockResolvedValueOnce("ok");
    await expect(withSigner(async () => signer, forget, action)).resolves.toBe("ok");
    expect(forget).toHaveBeenCalledTimes(1);
    expect(action).toHaveBeenCalledTimes(2);
  });

  it("retries only once", async () => {
    const forget = vi.fn(async () => {});
    const action = vi.fn().mockRejectedValue(unknownKey);
    await expect(withSigner(async () => signer, forget, action)).rejects.toBe(unknownKey);
    expect(action).toHaveBeenCalledTimes(2);
  });

  it("does not retry a genuinely bad signature", async () => {
    const bad = Object.assign(new Error("Signature invalid"), {
      body: { type: "https://gadamkhdeli.ge/problems/signature" },
    });
    const forget = vi.fn(async () => {});
    const action = vi.fn().mockRejectedValue(bad);
    await expect(withSigner(async () => signer, forget, action)).rejects.toBe(bad);
    expect(forget).not.toHaveBeenCalled();
    expect(action).toHaveBeenCalledTimes(1);
  });
});
