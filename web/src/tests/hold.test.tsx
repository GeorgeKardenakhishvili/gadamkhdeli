import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Hold, Purchase } from "@/types/contracts";
import { HoldStep, HoldView, isFinalHold } from "@/components/HoldStep";
import { LangProvider } from "@/components/LangProvider";
import { OrderCard } from "@/components/OrderCard";

const apiMock = vi.hoisted(() => ({ hold: vi.fn(), retryPayment: vi.fn(), tracking: vi.fn(), claimsFor: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: apiMock,
  ApiError: class ApiError extends Error {
    constructor(public status: number, public title: string) {
      super(title);
    }
  },
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const m = (n: number) => ({ amount_minor: n, currency: "GEL" as const });
const hold = (over: Partial<Hold> = {}): Hold => ({
  hold_id: "hold-1",
  hold_mandate_id: "hm-1",
  intent_mandate_id: "int-1",
  provider: "mock",
  provider_order_id: "gdk-hold-1",
  checkout_url: "http://localhost:8500/v1/mock/checkout/hold-1",
  status: "created",
  amount: m(250000),
  captured: m(0),
  released: m(0),
  capture_payment_id: null,
  error: null,
  created_at: "2026-12-06T10:00:00Z",
  updated_at: "2026-12-06T10:00:00Z",
  expires_at: "2026-12-07T10:00:00Z",
  ...over,
});
const wrap = (ui: React.ReactNode) => render(<LangProvider>{ui}</LangProvider>);

describe("HoldView", () => {
  it("waiting: shows the one-time authorise link (allow-listed) and the explanation", () => {
    wrap(<HoldView hold={{ ...hold(), checkout_url_allowed: true } as Hold} />);
    const link = screen.getByTestId("hold-link");
    expect(link.getAttribute("href")).toBe("http://localhost:8500/v1/mock/checkout/hold-1");
    expect(link.textContent).toContain("ერთხელ");
    expect(screen.getByTestId("hold-step").getAttribute("data-hold-status")).toBe("created");
    expect(screen.getByTestId("mock-badge")).toBeTruthy();
  });

  it("never renders a link that is not allow-listed", () => {
    wrap(<HoldView hold={hold({ checkout_url: "https://evil.example/pay" })} />);
    expect(screen.queryByTestId("hold-link")).toBeNull();
  });

  it("captured: amounts held, captured and released; no link", () => {
    wrap(<HoldView hold={hold({ status: "captured", captured: m(200800), released: m(49200), capture_payment_id: "pay-1" })} />);
    expect(screen.queryByTestId("hold-link")).toBeNull();
    expect(screen.getByTestId("hold-captured").textContent).toBe("2 008.00 ₾");
    expect(screen.getByTestId("hold-released").textContent).toBe("492.00 ₾");
  });

  it("unavailable: says manual payment, no amounts", () => {
    wrap(<HoldView hold={hold({ status: "unavailable", provider: null, checkout_url: null, error: "holds_unsupported" })} />);
    expect(screen.getByTestId("hold-step").textContent).toContain("ხელით");
    expect(screen.queryByTestId("hold-amounts")).toBeNull();
  });

  it("final statuses stop polling", () => {
    expect(isFinalHold(null)).toBe(true);
    expect(isFinalHold(hold({ status: "authorized" }))).toBe(false);
    expect(isFinalHold(hold({ status: "captured" }))).toBe(true);
  });
});

describe("HoldStep", () => {
  it("renders nothing for a mandate without a hold (404)", async () => {
    const { ApiError } = await import("@/lib/api");
    apiMock.hold.mockRejectedValue(new (ApiError as unknown as new (s: number, t: string) => Error)(404, "Not Found"));
    const { container } = wrap(<HoldStep intentId="int-1" />);
    await waitFor(() => expect(apiMock.hold).toHaveBeenCalledWith("int-1"));
    expect(container.querySelector("[data-testid=hold-step]")).toBeNull();
  });

  it("polls the hold and shows it", async () => {
    apiMock.hold.mockResolvedValue(hold({ status: "authorized" }));
    wrap(<HoldStep intentId="int-1" />);
    expect((await screen.findByTestId("hold-step")).getAttribute("data-hold-status")).toBe("authorized");
  });
});

const tc = {
  addons: [],
  addons_total: m(0),
  cash_part: m(200800),
  delivery: m(0),
  financing: null,
  financing_cost: m(0),
  flitt_charge: m(0),
  items_total: m(200800),
  quantity: 1,
  true_cost: m(200800),
  unit_price: m(200800),
};

const purchase = (over: Partial<Purchase>): Purchase =>
  ({
    purchase_id: "p1",
    intent_mandate_id: "int-1",
    shop_id: "gadget",
    checkout_id: "co-1",
    status: "payment_pending",
    reasons: [],
    amount: m(200800),
    refunded: m(0),
    true_cost: tc,
    checkout_url: null,
    order_id: null,
    ...over,
  }) as unknown as Purchase;

describe("OrderCard payment modes", () => {
  it("hold_capture: 'paid automatically from the hold', no Pay link", async () => {
    apiMock.hold.mockResolvedValue(hold({ status: "captured", captured: m(200800), released: m(49200) }));
    wrap(<OrderCard initial={purchase({ status: "completed", payment_mode: "hold_capture", hold_id: "hold-1" })} />);
    expect(screen.getByTestId("paid-from-hold").textContent).toContain("ავტომატურად");
    expect(screen.queryByTestId("pay-link")).toBeNull();
    expect(await screen.findByTestId("hold-step")).toBeTruthy();
  });

  it("hold_wait: offers 'pay manually instead' which switches to the redirect", async () => {
    apiMock.hold.mockResolvedValue(hold());
    apiMock.retryPayment.mockResolvedValue({});
    const onChange = vi.fn();
    wrap(<OrderCard initial={purchase({ status: "authorized", payment_mode: "hold_wait" })} onChange={onChange} />);
    fireEvent.click(screen.getByTestId("pay-manually"));
    await waitFor(() => expect(apiMock.retryPayment).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(onChange).toHaveBeenCalled());
  });

  it("redirect: unchanged Pay link", () => {
    wrap(
      <OrderCard
        initial={purchase({ payment_mode: "redirect", checkout_url: "https://pay.flitt.com/merchants/x?token=1" })}
      />,
    );
    expect(screen.getByTestId("pay-link")).toBeTruthy();
    expect(screen.queryByTestId("paid-from-hold")).toBeNull();
  });
});
