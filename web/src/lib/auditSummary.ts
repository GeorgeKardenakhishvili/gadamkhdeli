import type { AuditEvent } from "@/types/contracts";
import { formatMoney } from "./money";
import type { Tone } from "./status";

/** What an audit row shows at a glance, pulled from its (free-form) payload. */
export interface AuditDetails {
  /** Rule codes: R-ALLOW, R-APP-1, FW-INJ-1, R-REF-AUTO-MATCH… in first-seen order. */
  rules: string[];
  /** verdict / outcome / decision / status / event, e.g. "malicious", "allow", "approved". */
  outcome: string | null;
  /** Where the checked content came from, e.g. "shop:bazari/product:MB-LEN-T14-16". */
  source: string | null;
  confidence: number | null;
  /** Money fields (`*_minor`) as [label, "2008.00 ₾"]. */
  amounts: [string, string][];
  /** Identifiers (`*_id`) as [label, value]: intent, purchase, payment, claim, hold, run… */
  ids: [string, string][];
  /** A human sentence if the payload carries one (Georgian first). */
  text: string | null;
}

const OUTCOME_KEYS = ["verdict", "outcome", "decision", "status", "event", "to", "reason"];
const TEXT_KEYS = ["message_ka", "summary_ka", "reason_ka", "text_ka", "message", "detail"];
const RULE_RE = /^(R|FW|RT)-[A-Z0-9-]+$/;
const MAX_DEPTH = 4;

function walk(v: unknown, key: string, depth: number, visit: (key: string, v: unknown) => void): void {
  visit(key, v);
  if (depth >= MAX_DEPTH || v === null || typeof v !== "object") return;
  if (Array.isArray(v)) v.slice(0, 50).forEach((x) => walk(x, key, depth + 1, visit));
  else for (const [k, x] of Object.entries(v)) walk(x, k, depth + 1, visit);
}

export function auditDetails(e: Pick<AuditEvent, "payload">): AuditDetails {
  const p = e.payload ?? {};
  const rules: string[] = [];
  const amounts: [string, string][] = [];
  const ids: [string, string][] = [];
  const seenIds = new Set<string>();
  let nestedText: string | null = null;
  const addRule = (r: unknown) => {
    if (typeof r === "string" && RULE_RE.test(r) && !rules.includes(r)) rules.push(r);
  };
  walk(p, "", 0, (k, v) => {
    if (k === "rule_id" || k === "rule_ids" || k === "rules") {
      if (Array.isArray(v)) v.forEach(addRule);
      else addRule(v);
    }
    if (k.endsWith("_minor") && typeof v === "number" && amounts.length < 4) {
      amounts.push([k.replace(/_minor$/, "").replace(/_/g, " "), formatMoney({ amount_minor: v, currency: "GEL" })]);
    }
    if (nestedText === null && TEXT_KEYS.includes(k) && typeof v === "string" && v) nestedText = v;
    const isId = k.endsWith("_id") && k !== "rule_id" && k !== "key_id";
    if (isId && typeof v === "string" && v && !seenIds.has(v) && ids.length < 5) {
      seenIds.add(v);
      ids.push([k.replace(/_id$/, "").replace(/_/g, " "), v]);
    }
  });
  const str = (k: string) => (typeof p[k] === "string" && p[k] ? (p[k] as string) : null);
  const outcome = OUTCOME_KEYS.map(str).find((x) => x !== null) ?? null;
  const text = TEXT_KEYS.map(str).find((x) => x !== null) ?? nestedText;
  const conf = p["confidence_pct"];
  return {
    rules,
    outcome,
    source: str("source"),
    confidence: typeof conf === "number" ? conf : null,
    amounts,
    ids,
    text,
  };
}

const BAD = /block|deny|denied|fail|forged|malicious|reject|declin|tamper|replay|expired|suspicious/;
const GOOD = /allow|approved|paid|captured|completed|refunded|clean|ok|signed|authori[sz]ed/;

/** Colour for a row: red for refusals and failures, green for successes, blue otherwise. */
export function auditTone(e: Pick<AuditEvent, "type" | "payload">): Tone {
  const o = auditDetails(e).outcome ?? "";
  if (BAD.test(e.type) || BAD.test(o)) return "red";
  if (GOOD.test(o)) return "green";
  return "blue";
}

/** True when the row matches a free-text filter (type, actor, codes, ids or any payload text). */
export function auditMatches(e: AuditEvent, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const hay = `${e.seq} ${e.type} ${e.actor} ${e.trace_id ?? ""} ${JSON.stringify(e.payload ?? {})}`.toLowerCase();
  return q.split(/\s+/).every((w) => hay.includes(w));
}
