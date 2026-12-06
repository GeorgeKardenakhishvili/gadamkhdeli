import { describe, expect, it } from "vitest";
import type { AuditEvent } from "@/types/contracts";
import { auditDetails, auditMatches, auditTone } from "./auditSummary";
import { formatMoney } from "./money";

const ev = (type: string, payload: Record<string, unknown>, seq = 1): AuditEvent =>
  ({ seq, type, payload, actor: "control", hash: "h", prev_hash: "p", ts: "2026-12-06T09:00:00Z" }) as AuditEvent;

describe("auditDetails", () => {
  it("shows firewall rule codes, verdict, source and confidence", () => {
    const d = auditDetails(
      ev("firewall_block", {
        reason: "malicious",
        source: "shop:bazari/product:MB-LEN-T14-16",
        confidence_pct: 98,
        rule_ids: ["FW-INJ-1", "FW-OBF-1", "FW-INJ-1", "not a code"],
        run_id: "run-1",
      }),
    );
    expect(d.rules).toEqual(["FW-INJ-1", "FW-OBF-1"]);
    expect(d.outcome).toBe("malicious");
    expect(d.source).toBe("shop:bazari/product:MB-LEN-T14-16");
    expect(d.confidence).toBe(98);
    expect(d.ids).toEqual([["run", "run-1"]]);
  });

  it("finds policy rule codes nested in reasons, money and the Georgian message", () => {
    const d = auditDetails(
      ev("policy_decision", {
        outcome: "approve",
        purchase_id: "pur-1",
        reasons: [{ rule_id: "R-APP-1", message_ka: "ბიუჯეტს აჭარბებს" }],
        amount_minor: 200800,
      }),
    );
    expect(d.rules).toEqual(["R-APP-1"]);
    expect(d.outcome).toBe("approve");
    expect(d.amounts).toEqual([["amount", formatMoney({ amount_minor: 200800, currency: "GEL" })]]);
    expect(d.ids).toEqual([["purchase", "pur-1"]]);
    expect(d.text).toBe("ბიუჯეტს აჭარბებს");
  });

  it("copes with an empty payload", () => {
    const d = auditDetails({ payload: undefined });
    expect(d).toMatchObject({ rules: [], outcome: null, source: null, confidence: null, amounts: [], ids: [] });
  });
});

describe("auditTone", () => {
  it("is red for blocks and refusals, green for successes", () => {
    expect(auditTone(ev("firewall_block", {}))).toBe("red");
    expect(auditTone(ev("policy_decision", { outcome: "deny" }))).toBe("red");
    expect(auditTone(ev("payment_event", { status: "approved" }))).toBe("green");
    expect(auditTone(ev("agent_step", {}))).toBe("blue");
  });
});

describe("auditMatches", () => {
  it("matches every word against type, actor and payload", () => {
    const e = ev("firewall_block", { source: "shop:bazari", rule_ids: ["FW-INJ-1"] }, 42);
    expect(auditMatches(e, "")).toBe(true);
    expect(auditMatches(e, "fw-inj-1 bazari")).toBe(true);
    expect(auditMatches(e, "42")).toBe(true);
    expect(auditMatches(e, "gadget")).toBe(false);
  });
});
