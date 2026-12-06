import type { ApprovalDecision, IntentRecord } from "@/types/contracts";
import type { SigningPayload, UserSigner } from "./signing";

export interface FlowApi {
  intentPayload(id: string): Promise<SigningPayload>;
  signIntent(id: string, s: { key_id: string; signature: string }): Promise<IntentRecord>;
  approvalPayload(id: string, d: "approved" | "rejected"): Promise<SigningPayload>;
  decide(id: string, d: ApprovalDecision): Promise<unknown>;
}

const UNKNOWN_KEY_TYPE = "/unknown-signing-key";

/** Control answered "this key_id is not registered" (e.g. its store was reset). */
export function isUnknownKeyError(e: unknown): boolean {
  const type = (e as { body?: { type?: unknown } } | null)?.body?.type;
  return typeof type === "string" && type.endsWith(UNKNOWN_KEY_TYPE);
}

/**
 * Run a signing action; if control no longer knows our key, forget the registration
 * (the next getSigner() re-registers the same browser key) and retry exactly once.
 */
export async function withSigner<T>(
  getSigner: () => Promise<UserSigner>,
  forgetRegistration: () => Promise<void>,
  action: (s: UserSigner) => Promise<T>,
): Promise<T> {
  try {
    return await action(await getSigner());
  } catch (e) {
    if (!isUnknownKeyError(e)) throw e;
    await forgetRegistration();
    return action(await getSigner());
  }
}

/** Fetch control's canonical payload, sign exactly it, submit. */
export async function signIntentFlow(api: FlowApi, signer: UserSigner, id: string): Promise<IntentRecord> {
  const p = await api.intentPayload(id);
  const sig = await signer.sign(p);
  return api.signIntent(id, sig);
}

export async function decideFlow(
  api: FlowApi,
  signer: UserSigner,
  id: string,
  decision: "approved" | "rejected",
): Promise<unknown> {
  const p = await api.approvalPayload(id, decision);
  const sig = await signer.sign(p);
  const decided_at = String((p.payload as { decided_at?: unknown }).decided_at);
  return api.decide(id, { decided_at, decision, key_id: sig.key_id, signature: sig.signature });
}

export function secondsLeft(expiresAt: string, nowMs: number = Date.now()): number {
  return Math.max(0, Math.floor((Date.parse(expiresAt) - nowMs) / 1000));
}

export function formatCountdown(s: number): string {
  const m = Math.floor(s / 60);
  return `${m}:${(s % 60).toString().padStart(2, "0")}`;
}
