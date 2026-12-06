import type { Key } from "@/lib/i18n";
import type { ClaimStatus, IntentStatus, PurchaseStatus, RunEvent, TrueCostBreakdown, PaymentStatus } from "@/types/contracts";

export type Tone = "green" | "red" | "amber" | "blue" | "gray";

export function purchaseTone(s: PurchaseStatus): Tone {
  switch (s) {
    case "paid":
    case "completed":
      return "green";
    case "denied":
    case "payment_failed":
      return "red";
    case "awaiting_approval":
    case "payment_pending":
    case "authorized":
    case "requested":
      return "amber";
    case "refunding":
    case "partially_refunded":
    case "refunded":
      return "blue";
  }
}

export function intentTone(s: IntentStatus): Tone {
  switch (s) {
    case "active":
    case "fulfilled":
      return "green";
    case "watching":
    case "fulfilling":
      return "blue";
    case "draft":
      return "amber";
    default:
      return "gray";
  }
}

export const PURCHASE_TERMINAL: PurchaseStatus[] = ["paid", "completed", "payment_failed", "denied", "refunded"];

/** Poll target: stop once the purchase is paid/completed/payment_failed (or denied/refunded). */
export function isPurchaseSettled(s: PurchaseStatus): boolean {
  return PURCHASE_TERMINAL.includes(s);
}

export function paymentTone(s: PaymentStatus): Tone {
  return s === "approved" ? "green" : s === "declined" || s === "expired" ? "red" : "amber";
}

function isBreakdown(x: unknown): x is TrueCostBreakdown {
  return !!x && typeof x === "object" && "true_cost" in x && "cash_part" in x;
}

/** Find a TrueCostBreakdown inside a RunEvent.data (accepts a few plausible shapes). */
export function extractTrueCost(data: RunEvent["data"]): TrueCostBreakdown | null {
  if (!data) return null;
  if (isBreakdown(data)) return data;
  for (const key of ["true_cost", "breakdown", "decision"]) {
    const v = (data as Record<string, unknown>)[key];
    if (isBreakdown(v)) return v;
    if (v && typeof v === "object") {
      const inner = (v as Record<string, unknown>).true_cost;
      if (isBreakdown(inner)) return inner;
    }
  }
  return null;
}

export function eventDecision(data: RunEvent["data"]): string | null {
  if (!data) return null;
  const o = (data as Record<string, unknown>).outcome ?? (data as { decision?: { outcome?: unknown } }).decision?.outcome;
  return typeof o === "string" ? o : null;
}

/** Firewall verdict attached to an event (data.firewall.verdict | data.verdict). */
export function eventFirewall(data: RunEvent["data"]): "clean" | "suspicious" | "malicious" | "allow" | "escalate" | "block" | null {
  if (!data) return null;
  const d = data as Record<string, unknown>;
  const fw = (d.firewall ?? d) as Record<string, unknown>;
  const v = fw.verdict;
  return v === "clean" || v === "suspicious" || v === "malicious" || v === "allow" || v === "escalate" || v === "block" ? v : null;
}

export interface TerminalOffer {
  shop_id?: string;
  sku?: string;
  title_ka?: string;
  true_cost?: TrueCostBreakdown;
  breakdown_ka?: string;
  [k: string]: unknown;
}

export interface TerminalData {
  offers: TerminalOffer[];
  withheld: Array<Record<string, unknown>>;
  purchase_id?: string;
  rationale?: { criteria?: unknown; alternatives_considered?: unknown; why_chosen_ka?: string };
  terminal?: string;
}

/** Terminal RunEvent.data: offers[], withheld[], rationale{}, purchase_id. */
export function parseTerminal(data: RunEvent["data"]): TerminalData {
  const d = (data ?? {}) as Record<string, unknown>;
  return {
    offers: Array.isArray(d.offers) ? (d.offers as TerminalOffer[]) : [],
    withheld: Array.isArray(d.withheld) ? (d.withheld as Array<Record<string, unknown>>) : [],
    purchase_id: typeof d.purchase_id === "string" ? d.purchase_id : undefined,
    rationale: d.rationale && typeof d.rationale === "object" ? (d.rationale as TerminalData["rationale"]) : undefined,
    terminal: typeof d.terminal === "string" ? d.terminal : undefined,
  };
}

const CLAIM_KEYS: Record<ClaimStatus, Key> = {
  received: "claim_received",
  assessing: "claim_assessing",
  auto_refunded: "claim_auto_refunded",
  awaiting_store: "claim_awaiting_store",
  store_accepted: "claim_store_accepted",
  refunding: "claim_refunding",
  refunded: "claim_refunded",
  disputed: "claim_disputed",
  needs_review: "claim_needs_review",
  closed: "claim_closed",
};

/** i18n key for a claim status, or null for a status this UI does not know yet. */
export function claimStatusKey(s: string): Key | null {
  return (CLAIM_KEYS as Record<string, Key>)[s] ?? null;
}

export function claimTone(s: string): Tone {
  if (s === "disputed") return "red";
  if (s === "needs_review") return "amber";
  if (s === "closed") return "gray";
  if (s === "auto_refunded" || s === "refunded" || s === "store_accepted") return "green";
  return "blue";
}

/** Stock state of a catalog row for the products page. */
export type StockState = "out" | "low" | "ok";
export const LOW_STOCK = 3;
export function stockState(p: { stock: number; out_of_stock: boolean }): StockState {
  if (p.out_of_stock || p.stock <= 0) return "out";
  return p.stock <= LOW_STOCK ? "low" : "ok";
}
export function stockTone(s: StockState): Tone {
  return s === "out" ? "red" : s === "low" ? "amber" : "green";
}
