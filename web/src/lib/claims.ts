/** Pure helpers for damage claims (D11): routing-reason lines, timelines, tones. No React, no secrets. */
import type { Claim, ClaimScreening, ClaimStatus, FulfillmentStatus, RuleHit, StoreClaimState } from "@/types/contracts";
import { translate, type Key, type Lang } from "./i18n";
import { formatGel } from "./money";
import type { Tone } from "./status";

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** English text per control rule id; Georgian always comes from the server's message_ka. */
const RULE_KEYS: Record<string, Key> = {
  "R-REF-AUTO": "rr_auto",
  "R-REF-AUTO-ASSESS": "rr_assess",
  "R-REF-AUTO-MATCH": "rr_match",
  "R-REF-AUTO-DAMAGE": "rr_damage",
  "R-REF-AUTO-FW": "rr_fw",
  "R-REF-AUTO-FIRST": "rr_first",
  "R-REF-AUTO-WINDOW": "rr_window",
  "R-REF-AUTO-CAP": "rr_cap",
  "R-REF-STORE": "rr_store",
};

const DAMAGE_TYPES = ["screen_crack", "casing_dent", "scratches", "broken_part", "missing_parts", "liquid_damage", "other", "none", "unclear"];

export function damageTypeKey(dt: string | null | undefined): Key {
  return `dmg_${DAMAGE_TYPES.includes(dt ?? "") ? dt : "unclear"}` as Key;
}

export interface RoutingLine {
  rule_id: string;
  text: string;
  detail: string | null;
  tone: Tone;
}

function pctWithMin(lang: Lang, pct: number | null, min: number | null): string | null {
  if (pct === null) return null;
  return min === null ? `${pct}%` : `${pct}% (${translate(lang, "c_min")} ${min}%)`;
}

function detailFor(h: RuleHit, lang: Lang): string | null {
  const t = (k: Key) => translate(lang, k);
  const e = (h.evidence ?? {}) as Record<string, unknown>;
  const yesNo = (v: unknown) => (v === true ? t("c_yes") : v === false ? t("c_no") : null);
  const parts: string[] = [];
  const push = (s: string | null | undefined) => {
    if (s) parts.push(s);
  };
  switch (h.rule_id) {
    case "R-REF-AUTO-ASSESS":
      push(typeof e.assessment_status === "string" ? `${t("c_assessment")}: ${e.assessment_status}` : null);
      break;
    case "R-REF-AUTO-MATCH": {
      const yn = yesNo(e.matches_order);
      push(yn ? `${t("c_matches")}: ${yn}` : null);
      push(pctWithMin(lang, num(e.match_confidence), num(e.min_pct)));
      break;
    }
    case "R-REF-AUTO-DAMAGE": {
      if (e.damage_visible === false) push(t("c_damage_not_visible"));
      if (typeof e.damage_type === "string") push(t(damageTypeKey(e.damage_type)));
      push(pctWithMin(lang, num(e.damage_confidence), num(e.min_pct)));
      break;
    }
    case "R-REF-AUTO-FW": {
      if (e.checked === false) push(t("fw_unchecked"));
      if (e.note_flagged === true) push(t("fw_note"));
      if (e.image_text_flagged === true) push(t("fw_image_text"));
      if (e.summary_flagged === true) push(t("fw_summary"));
      const ids = Array.isArray(e.firewall_rule_ids) ? e.firewall_rule_ids.filter((x): x is string => typeof x === "string") : [];
      if (ids.length) push(ids.join(", "));
      break;
    }
    case "R-REF-AUTO-WINDOW": {
      const at = typeof e.delivered_at === "string" ? e.delivered_at.slice(0, 10) : t("c_unconfirmed");
      push(`${t("c_delivered")}: ${at}`);
      const d = num(e.window_days);
      if (d !== null) push(`${t("c_window")}: ${d} ${t("c_days")}`);
      break;
    }
    case "R-REF-AUTO-CAP": {
      const a = num(e.amount_minor);
      const c = num(e.cap_minor);
      if (a !== null && c !== null) push(`${formatGel(a)} > ${formatGel(c)}`);
      break;
    }
    case "R-REF-AUTO": {
      const m = num(e.match_confidence);
      if (m !== null) push(`${t("c_matches")} ${m}%`);
      const d = num(e.damage_confidence);
      if (typeof e.damage_type === "string") push(`${t(damageTypeKey(e.damage_type))}${d !== null ? ` ${d}%` : ""}`);
      const a = num(e.amount_minor);
      const c = num(e.cap_minor);
      if (a !== null && c !== null) push(`${formatGel(a)} ≤ ${formatGel(c)}`);
      break;
    }
    default:
      break;
  }
  return parts.length ? parts.join(" · ") : null;
}

/** Human-readable "why was it routed" lines. Routed (deny) reasons first, then allow/approve. */
export function routingLines(hits: RuleHit[] | null | undefined, lang: Lang): RoutingLine[] {
  const list = [...(hits ?? [])];
  list.sort((a, b) => Number(a.outcome !== "deny") - Number(b.outcome !== "deny"));
  return list.map((h) => {
    const key = RULE_KEYS[h.rule_id];
    return {
      rule_id: h.rule_id,
      text: lang === "ka" || !key ? h.message_ka : translate(lang, key),
      detail: detailFor(h, lang),
      tone: h.outcome === "deny" ? "amber" : "green",
    };
  });
}

const SETTLED: ClaimStatus[] = ["auto_refunded", "refunded", "disputed"];

/** Terminal claim states: polling stops here. needs_review retries automatically, so it keeps polling. */
export function isClaimSettled(s: ClaimStatus | string): boolean {
  return (SETTLED as string[]).includes(s);
}

export type StepState = "done" | "current" | "pending" | "failed" | "attention";
export interface TimelineStep {
  status: ClaimStatus;
  state: StepState;
}

const AUTO_PATH: ClaimStatus[] = ["received", "assessing", "auto_refunded"];
const AUTO_REFUNDING: ClaimStatus[] = ["received", "assessing", "refunding", "auto_refunded"];
const STORE_PATH: ClaimStatus[] = ["received", "assessing", "awaiting_store", "store_accepted", "refunding", "refunded"];
const DISPUTE_PATH: ClaimStatus[] = ["received", "assessing", "awaiting_store", "disputed"];

function pathFor(c: Pick<Claim, "status" | "store_claim_id">): ClaimStatus[] {
  switch (c.status) {
    case "auto_refunded":
      return AUTO_PATH;
    case "disputed":
      return DISPUTE_PATH;
    case "needs_review":
      return ["received", "assessing", "needs_review"];
    case "refunding":
      return c.store_claim_id ? STORE_PATH : AUTO_REFUNDING;
    case "received":
    case "assessing":
      return ["received", "assessing"];
    default:
      return STORE_PATH;
  }
}

/** Steps for the customer's claim timeline, with the state of each. */
export function claimTimeline(c: Pick<Claim, "status" | "store_claim_id">): TimelineStep[] {
  const path = pathFor(c);
  const cur = path.indexOf(c.status);
  return path.map((status, i) => {
    if (i < cur) return { status, state: "done" };
    if (i > cur) return { status, state: "pending" };
    if (status === "disputed") return { status, state: "failed" };
    if (status === "needs_review") return { status, state: "attention" };
    return { status, state: isClaimSettled(status) ? "done" : "current" };
  });
}

export function storeClaimTone(s: StoreClaimState | string): Tone {
  return s === "accepted" ? "green" : s === "disputed" ? "red" : "amber";
}

/** Confidence colour (display only; control's thresholds decide, not this). */
export function pctTone(pct: number | null | undefined, min = 85): Tone {
  if (pct === null || pct === undefined) return "gray";
  return pct >= min ? "green" : pct >= 50 ? "amber" : "red";
}

export type ScreeningFlag = "fw_unchecked" | "fw_note" | "fw_image_text" | "fw_summary";

export function screeningFlags(s: ClaimScreening | null | undefined): ScreeningFlag[] {
  if (!s) return [];
  if (!s.checked) return ["fw_unchecked"];
  const out: ScreeningFlag[] = [];
  if (s.note_flagged) out.push("fw_note");
  if (s.image_text_flagged) out.push("fw_image_text");
  if (s.summary_flagged) out.push("fw_summary");
  return out;
}

export function latestClaim(claims: Claim[] | null | undefined): Claim | null {
  if (!claims?.length) return null;
  return [...claims].sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
}

/** Report damage only once delivered, and not while another claim on this order is in flight. */
export function canReportDamage(delivery: FulfillmentStatus | string | null | undefined, claims: Claim[] | null | undefined): boolean {
  if (delivery !== "delivered") return false;
  return (claims ?? []).every((c) => isClaimSettled(c.status));
}

const ID_RE = /^[A-Za-z0-9_:.-]{1,80}$/;

/** Same-origin URL of a claim photo (the web proxies the shop's MOCK console). */
export function storePhotoUrl(shop: string, storeClaimId: string): string | null {
  if (!ID_RE.test(shop) || !ID_RE.test(storeClaimId) || storeClaimId.includes("..")) return null;
  return `/api/store/claims/${shop}/${storeClaimId}/photo`;
}
