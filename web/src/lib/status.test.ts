import { describe, expect, it } from "vitest";
import { stockState, stockTone, eventDecision, eventFirewall, extractTrueCost, isPurchaseSettled, parseTerminal, purchaseTone } from "./status";

const tc = { true_cost: { amount_minor: 1 }, cash_part: { amount_minor: 1 } };

describe("status helpers", () => {
  it("settles polling at paid/completed/payment_failed", () => {
    expect(isPurchaseSettled("paid")).toBe(true);
    expect(isPurchaseSettled("completed")).toBe(true);
    expect(isPurchaseSettled("payment_failed")).toBe(true);
    expect(isPurchaseSettled("payment_pending")).toBe(false);
    expect(purchaseTone("completed")).toBe("green");
    expect(purchaseTone("payment_failed")).toBe("red");
  });
  it("extracts breakdowns from several shapes", () => {
    expect(extractTrueCost(tc as never)).toBeTruthy();
    expect(extractTrueCost({ true_cost: tc } as never)).toBeTruthy();
    expect(extractTrueCost({ decision: { true_cost: tc } } as never)).toBeTruthy();
    expect(extractTrueCost({ nothing: 1 })).toBeNull();
  });
  it("reads decision and firewall verdicts", () => {
    expect(eventDecision({ outcome: "denied" })).toBe("denied");
    expect(eventFirewall({ firewall: { verdict: "block" } })).toBe("block");
    expect(eventFirewall({ verdict: "malicious" })).toBe("malicious");
    expect(eventFirewall({})).toBeNull();
  });
  it("parses terminal event data", () => {
    const t = parseTerminal({ offers: [{ sku: "a" }], withheld: [{ sku: "b" }], purchase_id: "p1", rationale: { why_chosen_ka: "x" } });
    expect(t.offers).toHaveLength(1);
    expect(t.withheld).toHaveLength(1);
    expect(t.purchase_id).toBe("p1");
    expect(parseTerminal(undefined).offers).toEqual([]);
  });
});

describe("claim status", () => {
  it("labels the store-forwarding statuses and tolerates unknown ones", async () => {
    const { claimStatusKey, claimTone } = await import("./status");
    expect(claimStatusKey("awaiting_store")).toBe("claim_awaiting_store");
    expect(claimStatusKey("auto_refunded")).toBe("claim_auto_refunded");
    expect(claimStatusKey("needs_review")).toBe("claim_needs_review");
    expect(claimStatusKey("something_new")).toBeNull();
    expect(claimTone("needs_review")).toBe("amber");
    expect(claimTone("awaiting_store")).toBe("blue");
    expect(claimTone("disputed")).toBe("red");
    expect(claimTone("refunded")).toBe("green");
    expect(claimStatusKey("closed")).toBe("claim_closed");
    expect(claimTone("closed")).toBe("gray");
  });
  it("classifies stock for the products page", () => {
    expect(stockState({ stock: 0, out_of_stock: false })).toBe("out");
    expect(stockState({ stock: 9, out_of_stock: true })).toBe("out");
    expect(stockState({ stock: 3, out_of_stock: false })).toBe("low");
    expect(stockState({ stock: 4, out_of_stock: false })).toBe("ok");
    expect(stockTone("out")).toBe("red");
    expect(stockTone("low")).toBe("amber");
    expect(stockTone("ok")).toBe("green");
  });
});
