"use client";
import { api } from "./api";
import { withSigner } from "./flows";
import { loadKey, saveKey } from "./keystore";
import { mockSigner, publicJwk, webCryptoSigner, type UserSigner } from "./signing";

const USER_ID = "demo-user";
let cached: Promise<UserSigner> | null = null;

async function webCrypto(): Promise<UserSigner> {
  if (typeof crypto === "undefined" || !crypto.subtle || typeof indexedDB === "undefined") {
    throw new Error("no webcrypto");
  }
  let stored = await loadKey();
  if (!stored) {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    stored = { privateKey: pair.privateKey, publicKey: pair.publicKey };
  }
  if (!stored.keyId) {
    const raw = await crypto.subtle.exportKey("jwk", stored.publicKey);
    const reg = await api.registerKey({ user_id: USER_ID, public_key_jwk: publicJwk(raw) });
    stored.keyId = reg.key_id;
  }
  await saveKey(stored);
  return webCryptoSigner(stored.privateKey, stored.keyId!);
}

/** Drop the remembered key_id (keep the key pair) so the next signer re-registers it. */
export async function forgetRegistration(): Promise<void> {
  cached = null;
  if (typeof indexedDB === "undefined") return;
  const stored = await loadKey();
  if (stored?.keyId) {
    delete stored.keyId;
    await saveKey(stored);
  }
}

/** Sign with the user's key, re-registering it once if control has forgotten it. */
export function withUserSigner<T>(action: (s: UserSigner) => Promise<T>): Promise<T> {
  return withSigner(getUserSigner, forgetRegistration, action);
}

/** Prefer a browser-held Ed25519 key; fall back to control's UserSignerMOCK. */
export function getUserSigner(): Promise<UserSigner> {
  if (!cached) {
    cached = webCrypto().catch(() => mockSigner((p) => api.devSign(p)));
    cached.catch(() => (cached = null));
  }
  return cached;
}
