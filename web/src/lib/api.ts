import type {
  ApprovalDecision,
  ApprovalRequest,
  AuditEvent,
  AuditVerifyResult,
  ChatReply,
  ChatTurn,
  Claim,
  ClaimEvidence,
  DisputePacket,
  Hold,
  IntentDraft,
  IntentRecord,
  MerchantRecord,
  Purchase,
  PurchaseDecision,
  Run,
  StoreClaimState,
  Tracking,
  UserSignature,
} from "@/types/contracts";
import type { SigningPayload } from "./signing";

/** Shop staff catalog row (merchant DEMO admin view, MOCK). */
export interface AdminProduct {
  sku: string;
  title_ka: string;
  category: string;
  specs: Record<string, string>;
  currency: string;
  base_price_minor: number;
  price_minor: number;
  delivery_minor: number;
  seed_stock: number;
  stock: number;
  sold: number;
  out_of_stock: boolean;
  attack: string | null;
}
export interface AdminShopProducts {
  shop: string;
  products: AdminProduct[];
  error: string | null;
}

/** A claim as the shop owner sees it (merchant MOCK store console view; photo bytes omitted). */
export type StoreClaimView = Omit<ClaimEvidence, "photo_b64"> & {
  store_claim_id: string;
  received_at: string;
  status: StoreClaimState;
  reason_ka: string;
  decided_at: string | null;
  photo_url: string;
};
export interface StoreShopClaims {
  shop: string;
  claims: StoreClaimView[];
  error: string | null;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public title: string,
    public detail?: string,
    public body?: Record<string, unknown>,
  ) {
    super(title);
  }
}

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store", ...init });
  } catch {
    throw new ApiError(0, "network");
  }
  if (!res.ok) {
    let title = res.statusText;
    let detail: string | undefined;
    let body: Record<string, unknown> | undefined;
    try {
      const j = await res.json();
      body = j;
      title = j.title ?? title;
      detail = typeof j.detail === "string" ? j.detail : j.detail ? JSON.stringify(j.detail) : undefined;
    } catch {
      /* not json */
    }
    throw new ApiError(res.status, title, detail, body);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const json = (method: string, body?: unknown): RequestInit => ({
  method,
  headers: { "content-type": "application/json" },
  body: body === undefined ? undefined : JSON.stringify(body),
});

export const api = {
  health: () => call<Record<string, boolean>>("/api/health"),
  chat: (t: ChatTurn) => call<ChatReply>("/api/chat", json("POST", t)),
  createRun: (intent_mandate_id: string) => call<Run>("/api/runs", json("POST", { intent_mandate_id })),
  getRun: (id: string) => call<Run>(`/api/runs/${id}`),
  registerKey: (body: unknown) => call<{ user_id: string; key_id: string; mock?: boolean }>("/api/users/keys", json("POST", body)),
  devSign: (payload: Record<string, unknown>) =>
    call<{ signature: string; key_id: string; signer?: string }>("/api/dev/sign", json("POST", { payload })),
  createIntent: (d: IntentDraft) => call<IntentRecord>("/api/mandates", json("POST", d)),
  listIntents: () => call<IntentRecord[]>("/api/mandates"),
  getIntent: (id: string) => call<IntentRecord>(`/api/mandates/${encodeURIComponent(id)}`),
  intentPayload: (id: string) => call<SigningPayload>(`/api/mandates/${id}/signing-payload`),
  signIntent: (id: string, s: UserSignature) => call<IntentRecord>(`/api/mandates/${id}/sign`, json("POST", s)),
  revokeIntent: (id: string) => call<IntentRecord>(`/api/mandates/${id}/revoke`, json("POST")),
  hold: (intentId: string) => call<Hold>(`/api/mandates/${encodeURIComponent(intentId)}/hold`),
  merchants: () => call<MerchantRecord[]>("/api/merchants"),
  purchases: () => call<Purchase[]>("/api/purchases"),
  purchase: (id: string) => call<Purchase>(`/api/purchases/${id}`),
  retryPayment: (id: string) => call<PurchaseDecision>(`/api/purchases/${id}/retry-payment`, json("POST")),
  approvals: () => call<ApprovalRequest[]>("/api/approvals?status=pending"),
  approvalPayload: (id: string, decision: "approved" | "rejected") =>
    call<SigningPayload>(`/api/approvals/${id}/signing-payload?decision=${decision}`),
  decide: (id: string, d: ApprovalDecision) => call<unknown>(`/api/approvals/${id}/decision`, json("POST", d)),
  audit: (afterSeq = 0, limit = 200) => call<AuditEvent[]>(`/api/audit?after_seq=${afterSeq}&limit=${limit}`),
  verifyAudit: () => call<AuditVerifyResult>("/api/audit/verify"),
  tamper: (seq: number) => call<unknown>(`/api/audit/tamper/${seq}`, json("POST")),
  tracking: (orderId: string) => call<Tracking>(`/api/orders/${orderId}/tracking`),
  claim: (id: string) => call<Claim>(`/api/claims/${id}`),
  submitClaim: (form: FormData) => call<Claim>("/api/claims", { method: "POST", body: form }),
  claimsFor: (orderId: string) => call<Claim[]>(`/api/claims?order_id=${encodeURIComponent(orderId)}`),
  claimPacket: (id: string) => call<DisputePacket>(`/api/claims/${encodeURIComponent(id)}/packet`),
  claimsTick: () => call<{ status: string }>("/api/claims/tick", json("POST")),
  storeClaims: () => call<StoreShopClaims[]>("/api/store/claims"),
  storeDecide: (shop: string, id: string, action: "accept" | "dispute", body: { reason_ka?: string } = {}) =>
    call<StoreClaimView>(`/api/store/claims/${encodeURIComponent(shop)}/${encodeURIComponent(id)}/${action}`, json("POST", body)),
  adminDemo: (action: string, body: Record<string, unknown> = {}) => call<unknown>(`/api/admin/demo/${action}`, json("POST", body)),
  adminShops: () => call<string[]>("/api/admin/demo/shops"),
  adminProducts: () => call<AdminShopProducts[]>("/api/admin/demo/products"),
};
