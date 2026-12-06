import type { Jwk, UserSignature } from "@/types/contracts";

const enc = new TextEncoder();

export function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Sign EXACTLY the UTF-8 bytes of the canonical JSON string control returned. */
export async function signCanonical(privateKey: CryptoKey, canonical: string): Promise<string> {
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, enc.encode(canonical));
  return b64url(sig);
}

export function publicJwk(raw: JsonWebKey): Jwk {
  return { kty: "OKP", crv: "Ed25519", x: raw.x as string, alg: "EdDSA", use: "sig" };
}

export interface SigningPayload {
  payload: Record<string, unknown>;
  canonical: string;
}

/** A signer turns control's signing-payload into a UserSignature. */
export interface UserSigner {
  kind: "webcrypto" | "mock";
  sign(p: SigningPayload): Promise<UserSignature>;
}

export function webCryptoSigner(privateKey: CryptoKey, keyId: string): UserSigner {
  return {
    kind: "webcrypto",
    async sign(p) {
      return { key_id: keyId, signature: await signCanonical(privateKey, p.canonical) };
    },
  };
}

/** UserSignerMOCK: control signs with a custodial dev key (DEMO_MODE). */
export function mockSigner(post: (payload: Record<string, unknown>) => Promise<{ signature: string; key_id: string }>): UserSigner {
  return {
    kind: "mock",
    async sign(p) {
      const r = await post(p.payload);
      return { key_id: r.key_id, signature: r.signature };
    },
  };
}
