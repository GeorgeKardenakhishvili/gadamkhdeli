import { describe, expect, it } from "vitest";
import type { Claim, ClaimScreening, RuleHit } from "@/types/contracts";
import {
  canReportDamage,
  claimTimeline,
  damageTypeKey,
  isClaimSettled,
  latestClaim,
  pctTone,
  routingLines,
  screeningFlags,
  storeClaimTone,
  storePhotoUrl,
} from "./claims";

const hit = (rule_id: string, outcome: RuleHit["outcome"], evidence: Record<string, unknown> = {}, message_ka = `ka:${rule_id}`): RuleHit => ({
  rule_id,
  outcome,
  message_ka,
  evidence,
});

const claim = (status: Claim["status"], extra: Partial<Claim> = {}): Claim => ({
  claim_id: "c1",
  order_id: "o1",
  kind: "damaged",
  status,
  created_at: "2026-12-06T10:00:00Z",
  ...extra,
});

describe("routingLines", () => {
  const hits = [
    hit("R-REF-AUTO-MATCH", "deny", { condition: "matches_order", matches_order: false, match_confidence: 40, min_pct: 85 }),
    hit("R-REF-AUTO-DAMAGE", "deny", { condition: "damage_visible", damage_visible: true, damage_type: "screen_crack", damage_confidence: 60, min_pct: 85 }),
    hit("R-REF-AUTO-CAP", "deny", { condition: "amount_within_cap", amount_minor: 239900, cap_minor: 50000 }),
    hit("R-REF-AUTO-FW", "deny", { condition: "firewall_clean", checked: true, image_text_flagged: true, firewall_rule_ids: ["FW-REF-1"] }),
    hit("R-REF-AUTO-WINDOW", "deny", { condition: "delivered_within_window", delivered_at: null, window_days: 14 }),
    hit("R-REF-AUTO-FIRST", "deny", { condition: "first_claim" }),
  ];

  it("keeps the server's Georgian message and adds numeric detail", () => {
    const lines = routingLines(hits, "ka");
    expect(lines.map((l) => l.text)).toEqual(hits.map((h) => h.message_ka));
    expect(lines[0].detail).toContain("40%");
    expect(lines[0].detail).toContain("85%");
    expect(lines[0].detail).toContain("არა");
    expect(lines[1].detail).toContain("ეკრანის");
    expect(lines[2].detail).toContain("2 399.00 ₾");
    expect(lines[2].detail).toContain("500.00 ₾");
    expect(lines[3].detail).toContain("FW-REF-1");
    expect(lines[4].detail).toContain("14");
    expect(lines[5].detail).toBeNull();
    expect(lines.every((l) => l.tone === "amber")).toBe(true);
  });

  it("translates known rules to English and falls back to message_ka", () => {
    const en = routingLines([...hits, hit("R-UNKNOWN", "deny", {}, "უცნობი")], "en");
    expect(en[0].text).toMatch(/ordered item/i);
    expect(en[0].detail).toContain("no");
    expect(en[2].text).toMatch(/cap/i);
    expect(en[6].text).toBe("უცნობი");
  });

  it("shows an allow hit in green, after the routed reasons", () => {
    const lines = routingLines(
      [hit("R-REF-AUTO", "allow", { match_confidence: 95, damage_type: "screen_crack", damage_confidence: 92, amount_minor: 10000, cap_minor: 50000 }), hits[5]],
      "en",
    );
    expect(lines[0].rule_id).toBe("R-REF-AUTO-FIRST");
    expect(lines[1].tone).toBe("green");
    expect(lines[1].detail).toContain("95%");
    expect(lines[1].detail).toContain("100.00 ₾");
  });

  it("ignores non-numeric evidence instead of printing garbage", () => {
    const [l] = routingLines([hit("R-REF-AUTO-MATCH", "deny", { match_confidence: "lots" })], "en");
    expect(l.detail ?? "").not.toContain("lots");
    expect(routingLines(undefined, "ka")).toEqual([]);
  });
});

describe("claim status mapping", () => {
  it("settles only on terminal states", () => {
    for (const s of ["auto_refunded", "refunded", "disputed"] as const) expect(isClaimSettled(s)).toBe(true);
    for (const s of ["received", "assessing", "awaiting_store", "store_accepted", "refunding", "needs_review"] as const) expect(isClaimSettled(s)).toBe(false);
  });

  it("builds the auto-refund timeline", () => {
    const tl = claimTimeline(claim("auto_refunded"));
    expect(tl.map((s) => s.status)).toEqual(["received", "assessing", "auto_refunded"]);
    expect(tl.map((s) => s.state)).toEqual(["done", "done", "done"]);
  });

  it("builds the store timeline with the current step", () => {
    const tl = claimTimeline(claim("awaiting_store", { store_claim_id: "sc1" }));
    expect(tl.map((s) => s.status)).toEqual(["received", "assessing", "awaiting_store", "store_accepted", "refunding", "refunded"]);
    expect(tl.map((s) => s.state)).toEqual(["done", "done", "current", "pending", "pending", "pending"]);
  });

  it("marks a dispute as failed and needs_review as attention", () => {
    const d = claimTimeline(claim("disputed", { store_claim_id: "sc1" }));
    expect(d.map((s) => s.status)).toEqual(["received", "assessing", "awaiting_store", "disputed"]);
    expect(d[3].state).toBe("failed");
    const r = claimTimeline(claim("needs_review"));
    expect(r[r.length - 1]).toEqual({ status: "needs_review", state: "attention" });
  });

  it("an auto refund in flight (no store claim) stays on the auto path", () => {
    expect(claimTimeline(claim("refunding")).map((s) => s.status)).toEqual(["received", "assessing", "refunding", "auto_refunded"]);
    expect(claimTimeline(claim("refunding", { store_claim_id: "sc" })).map((s) => s.status)).toContain("store_accepted");
  });

  it("store tones and damage keys", () => {
    expect(storeClaimTone("received")).toBe("amber");
    expect(storeClaimTone("accepted")).toBe("green");
    expect(storeClaimTone("disputed")).toBe("red");
    expect(damageTypeKey("screen_crack")).toBe("dmg_screen_crack");
    expect(damageTypeKey("whatever")).toBe("dmg_unclear");
    expect(pctTone(90)).toBe("green");
    expect(pctTone(60)).toBe("amber");
    expect(pctTone(10)).toBe("red");
  });

  it("lists firewall screening flags, fail-closed when unchecked", () => {
    const s = (x: Partial<ClaimScreening>): ClaimScreening => ({ checked: true, clean: true, ...x });
    expect(screeningFlags(s({}))).toEqual([]);
    expect(screeningFlags(s({ clean: false, note_flagged: true, image_text_flagged: true }))).toEqual(["fw_note", "fw_image_text"]);
    expect(screeningFlags(s({ checked: false, clean: false }))).toEqual(["fw_unchecked"]);
    expect(screeningFlags(null)).toEqual([]);
  });

  it("picks the newest claim and gates the report button", () => {
    const old = claim("disputed", { claim_id: "a", created_at: "2026-12-01T00:00:00Z" });
    const neu = claim("awaiting_store", { claim_id: "b", created_at: "2026-12-05T00:00:00Z" });
    expect(latestClaim([old, neu])?.claim_id).toBe("b");
    expect(latestClaim([])).toBeNull();
    expect(canReportDamage("delivered", [])).toBe(true);
    expect(canReportDamage("shipped", [])).toBe(false);
    expect(canReportDamage("delivered", [neu])).toBe(false);
    expect(canReportDamage("delivered", [old])).toBe(true);
  });

  it("builds the same-origin photo URL and rejects odd ids", () => {
    expect(storePhotoUrl("techno", "sc_1")).toBe("/api/store/claims/techno/sc_1/photo");
    expect(storePhotoUrl("techno", "../x")).toBeNull();
  });
});
