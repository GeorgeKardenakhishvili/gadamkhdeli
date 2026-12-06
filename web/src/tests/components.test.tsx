import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApprovalRequest, RunEvent, TrueCostBreakdown } from "@/types/contracts";
import { ApprovalCard } from "@/components/ApprovalCard";
import { LangProvider } from "@/components/LangProvider";
import { RunEventItem } from "@/components/RunTimeline";
import { TrueCostCard } from "@/components/TrueCostCard";
import { VerifyResult } from "@/components/AuditPanel";
import { MandateRow } from "@/components/MandatesPanel";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));

vi.mock("@/lib/signer", () => {
  const getUserSigner = vi.fn();
  return {
    getUserSigner,
    withUserSigner: async (action: (s: unknown) => Promise<unknown>) => action(await getUserSigner()),
  };
});
vi.mock("next/link", () => ({ default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a> }));

afterEach(cleanup);
const wrap = (ui: React.ReactNode) => render(<LangProvider>{ui}</LangProvider>);
const m = (n: number) => ({ amount_minor: n, currency: "GEL" as const });

const tc: TrueCostBreakdown = {
  addons: [{ addon_id: "ins", amount: m(15000), mandatory: false, title_ka: "დაზღვევა" }],
  addons_total: m(15000),
  cash_part: m(239900),
  delivery: m(1000),
  financing: { apr_bp: 1200, down_payment: m(50000), interest: m(9000), monthly_fee_total: m(3000), months: 12, plan_id: "p12", total: m(260000), upfront_fee: m(2000) },
  financing_cost: m(14000),
  flitt_charge: m(500),
  items_total: m(239900),
  quantity: 1,
  true_cost: m(256400),
  unit_price: m(239900),
};

describe("TrueCostCard", () => {
  it("shows GEL total, add-ons and installment breakdown", () => {
    wrap(<TrueCostCard tc={tc} />);
    expect(screen.getByTestId("true-cost-total").textContent).toBe("2 564.00 ₾");
    expect(screen.getByText("დაზღვევა")).toBeTruthy();
    expect(screen.getByTestId("installment-breakdown").textContent).toContain("2 600.00 ₾");
  });
});

describe("RunEventItem", () => {
  const ev = (type: RunEvent["type"], data: RunEvent["data"], text = "x"): RunEvent => ({ run_id: "r", seq: 1, ts: "t", type, text_ka: text, data });
  it("renders withheld offers in red with a firewall badge", () => {
    const { container } = wrap(<RunEventItem ev={ev("offer_withheld", { verdict: "malicious" }, "ბლოკი")} />);
    expect(container.querySelector("li")?.className).toContain("bg-danger-soft");
    expect(screen.getAllByText(/ფაიერვოლ/).length).toBeGreaterThan(0);
  });
  it("links to approvals when approval is required", () => {
    wrap(<RunEventItem ev={ev("purchase_decision", { outcome: "approval_required" })} />);
    expect(screen.getByRole("link").getAttribute("href")).toBe("/approvals");
  });
});

describe("ApprovalCard", () => {
  const base: ApprovalRequest = {
    id: "ap1", kind: "purchase", created_at: "2026-01-01T00:00:00Z",
    expires_at: new Date(Date.now() + 600_000).toISOString(), subject_hash: "h", status: "pending",
    diff: [{ field: "budget", intent: "2 500.00 ₾", cart: "2 700.00 ₾", ok: false }],
    reasons: [{ rule_id: "R-OVER", outcome: "approve", message_ka: "ბიუჯეტზე მეტია" }],
  };
  it("shows diff, reasons and enabled actions", () => {
    wrap(<ApprovalCard req={base} onDone={() => {}} />);
    expect(screen.getByTestId("diff-table").textContent).toContain("2 700.00 ₾");
    expect(screen.getByText("ბიუჯეტზე მეტია")).toBeTruthy();
    expect((screen.getByText("დამტკიცება და ხელმოწერა") as HTMLButtonElement).disabled).toBe(false);
  });
  it("disables actions when expired", () => {
    wrap(<ApprovalCard req={{ ...base, expires_at: "2020-01-01T00:00:00Z" }} onDone={() => {}} />);
    expect((screen.getByText("დამტკიცება და ხელმოწერა") as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByText("უარყოფა") as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("ვადაგასულია")).toBeTruthy();
  });
});

describe("VerifyResult", () => {
  it("green OK vs red first_bad_seq", () => {
    wrap(<VerifyResult r={{ ok: true, length: 12 }} />);
    expect(screen.getByTestId("verify-ok")).toBeTruthy();
    cleanup();
    wrap(<VerifyResult r={{ ok: false, length: 12, first_bad_seq: 7 }} />);
    expect(screen.getByTestId("verify-bad").textContent).toContain("7");
  });
  it("language toggle exists in provider context default ka", () => {
    wrap(<VerifyResult r={{ ok: true, length: 1 }} />);
    expect(screen.getByText(/ჯაჭვი მთლიანია/)).toBeTruthy();
    fireEvent.click(document.body);
  });
});

describe("ApprovalCard 409 with new approval", () => {
  it("shows the new-confirmation message and refreshes", async () => {
    const { ApiError } = await import("@/lib/api");
    const { getUserSigner } = await import("@/lib/signer");
    const { api } = await import("@/lib/api");
    const { waitFor } = await import("@testing-library/react");
    vi.mocked(getUserSigner).mockResolvedValue({ kind: "mock", sign: async () => ({ key_id: "k", signature: "s" }) });
    vi.spyOn(api, "approvalPayload").mockResolvedValue({ payload: { decided_at: "t" }, canonical: "{}" });
    vi.spyOn(api, "decide").mockRejectedValue(new ApiError(409, "changed", undefined, { approval_id: "ap2" }));
    const onDone = vi.fn();
    wrap(<ApprovalCard req={{ id: "ap1", kind: "purchase", created_at: "t", expires_at: new Date(Date.now() + 600_000).toISOString(), subject_hash: "h", status: "pending" }} onDone={onDone} />);
    fireEvent.click(screen.getByText("დამტკიცება და ხელმოწერა"));
    await waitFor(() => expect(screen.getByText("ახალი დადასტურება საჭიროა")).toBeTruthy());
    expect(onDone).toHaveBeenCalled();
  });
});


describe("MandateRow", () => {
  const rec = (extra: Record<string, unknown>) =>
    ({
      status: "active",
      updated_at: "2026-12-05T10:00:00Z",
      mandate: {
        id: "int-1",
        user_id: "demo-user",
        mode: "buy_now",
        natural_language_description: "ლეპტოპი",
        categories: ["laptop"],
        budget_max: { amount_minor: 250000, currency: "GEL" },
        max_installment_months: 0,
        allow_installments: false,
        intent_expiry: "2026-12-06T10:00:00Z",
        nonce: "n",
        created_at: "2026-12-05T10:00:00Z",
      },
      ...extra,
    }) as never;

  it("offers Run for an active mandate without an open purchase", () => {
    wrap(<MandateRow rec={rec({})} onChange={() => {}} setError={() => {}} />);
    expect(screen.getByText("გაშვება")).toBeTruthy();
    expect(screen.queryByTestId("mandate-open-purchase")).toBeNull();
  });

  it("replaces Run with a link to approvals while a purchase is open (no double order)", () => {
    wrap(<MandateRow rec={rec({ open_purchase_id: "pur-1" })} onChange={() => {}} setError={() => {}} />);
    expect(screen.queryByText("გაშვება")).toBeNull();
    // next/link is mocked as a bare <a href>, so find it by its text.
    const link = screen.getByText(/შეკვეთა ელოდება დადასტურებას/).closest("a");
    expect(link?.getAttribute("href")).toBe("/approvals");
  });
});
