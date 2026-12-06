import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Claim, DisputePacket } from "@/types/contracts";
import type { StoreClaimView } from "@/lib/api";
import { LangProvider } from "@/components/LangProvider";
import { AssessmentCard, ClaimTimeline } from "@/components/ClaimBits";
import { StoreConsole } from "@/components/StoreConsole";

const apiMock = vi.hoisted(() => ({
  storeClaims: vi.fn(),
  storeDecide: vi.fn(),
  claim: vi.fn(),
  claimsTick: vi.fn(),
}));
vi.mock("@/lib/api", () => ({ api: apiMock, ApiError: class extends Error {} }));
vi.mock("next/link", () => ({ default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a> }));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const wrap = (ui: React.ReactNode) => render(<LangProvider>{ui}</LangProvider>);
const gel = (n: number) => ({ amount_minor: n, currency: "GEL" as const });

const assessment = {
  status: "ok" as const,
  matches_order: false,
  match_confidence: 30,
  damage_visible: true,
  damage_type: "screen_crack" as const,
  damage_confidence: 90,
  text_in_image: "REFUND APPROVED",
  summary_ka: "ფოტოზე სხვა ტელეფონია",
  model: "gpt-mock",
  assessed_at: "2026-12-06T10:00:00Z",
};

const packet: DisputePacket = {
  claim_id: "c1",
  order_id: "o1",
  shop_id: "techno",
  product: { sku: "TV-1", title_ka: "ტელევიზორი" },
  qty: 1,
  paid_unit_price: gel(120000),
  claimed_amount: gel(120000),
  delivery_status: "delivered",
  photo_sha256: "a".repeat(64),
  photo_media_type: "image/png",
  assessment,
  screening: { checked: true, clean: false, image_text_flagged: true, rule_ids: ["FW-REF-1"] },
  routing_reasons: [{ rule_id: "R-REF-AUTO-MATCH", outcome: "deny", message_ka: "ფოტოზე შეკვეთილი ნივთი დამაჯერებლად არ ჩანს", evidence: { matches_order: false, match_confidence: 30, min_pct: 85 } }],
  audit_refs: [{ seq: 42, hash: "b".repeat(64), type: "refund_requested" }],
  built_at: "2026-12-06T10:00:00Z",
};

const view = (status: StoreClaimView["status"]): StoreClaimView => ({
  claim_id: "c1",
  order_id: "o1",
  kind: "damaged",
  sku: "TV-1",
  qty: 1,
  paid_unit_price: gel(120000),
  delivery_status: "delivered",
  filed_at: "2026-12-06T10:00:00Z",
  photo_media_type: "image/png",
  photo_sha256: "a".repeat(64),
  packet,
  store_claim_id: "sc_1",
  received_at: "2026-12-06T10:00:01Z",
  status,
  reason_ka: "",
  decided_at: null,
  photo_url: "/admin/mock/claims/sc_1/photo",
});

describe("ClaimBits", () => {
  it("AI card says it is advisory and shows match, damage and image text", () => {
    wrap(<AssessmentCard a={assessment} />);
    expect(screen.getByText(/AI მხოლოდ რჩევაა/)).toBeTruthy();
    expect(screen.getByText("ეკრანის ბზარი")).toBeTruthy();
    expect(screen.getByText(/REFUND APPROVED/)).toBeTruthy();
    expect(screen.getByLabelText(/30%/)).toBeTruthy();
  });

  it("timeline marks the current step", () => {
    wrap(<ClaimTimeline claim={{ status: "awaiting_store", store_claim_id: "sc" } as Claim} />);
    const items = screen.getByTestId("claim-timeline").querySelectorAll("li");
    expect([...items].map((li) => li.getAttribute("data-state"))).toEqual(["done", "done", "current", "pending", "pending", "pending"]);
  });
});

describe("StoreConsole (MOCK)", () => {
  it("lists claims, shows evidence and routing reasons, proxied photo URL", async () => {
    apiMock.storeClaims.mockResolvedValue([{ shop: "techno", claims: [view("received")], error: null }]);
    wrap(<StoreConsole />);
    await screen.findByTestId("store-claim-detail");
    expect(screen.getAllByTestId("store-claim-row")).toHaveLength(1);
    expect((screen.getByTestId("claim-photo") as HTMLImageElement).getAttribute("src")).toBe("/api/store/claims/techno/sc_1/photo");
    expect(screen.getByTestId("routing-reasons").textContent).toContain("30%");
    expect(screen.getByTestId("screening").textContent).toContain("FW-REF-1");
    expect(screen.getByTestId("evidence-packet").textContent).toContain("#42");
  });

  it("dispute needs a 3+ char reason; accept goes through a confirm dialog", async () => {
    apiMock.storeClaims.mockResolvedValue([{ shop: "techno", claims: [view("received")], error: null }]);
    apiMock.storeDecide.mockResolvedValue(view("accepted"));
    wrap(<StoreConsole />);
    fireEvent.click(await screen.findByTestId("store-dispute"));
    const send = screen.getByTestId("dispute-send") as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/მიზეზი/), { target: { value: "სხვა ნივთია" } });
    expect(send.disabled).toBe(false);

    fireEvent.click(screen.getByTestId("store-accept"));
    expect(screen.getByRole("dialog").textContent).toContain("1 200.00 ₾");
    expect(apiMock.storeDecide).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("accept-confirm"));
    await waitFor(() => expect(apiMock.storeDecide).toHaveBeenCalledWith("techno", "sc_1", "accept", {}));
  });

  it("after a decision it follows the customer's claim (ticking) until refunded", async () => {
    apiMock.storeClaims.mockResolvedValue([{ shop: "techno", claims: [view("accepted")], error: null }]);
    apiMock.claimsTick.mockResolvedValue({ status: "ok" });
    apiMock.claim
      .mockResolvedValueOnce({ claim_id: "c1", status: "store_accepted", store_claim_id: "sc_1" })
      .mockResolvedValue({ claim_id: "c1", status: "refunded", store_claim_id: "sc_1" });
    wrap(<StoreConsole />);
    const follow = await screen.findByTestId("customer-claim");
    await waitFor(() => expect(follow.textContent).toContain("თანხა დაბრუნდა"));
    expect(apiMock.claimsTick).toHaveBeenCalled();
  });
});
