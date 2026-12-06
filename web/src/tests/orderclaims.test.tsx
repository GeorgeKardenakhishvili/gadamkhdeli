import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Purchase } from "@/types/contracts";
import { LangProvider } from "@/components/LangProvider";
import { OrderAftercare } from "@/components/OrderClaims";

const apiMock = vi.hoisted(() => ({ tracking: vi.fn(), claimsFor: vi.fn(), submitClaim: vi.fn(), claimsTick: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: apiMock, ApiError: class extends Error {} }));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const purchase = { purchase_id: "p1", order_id: "o1", status: "refunded", refunded: { amount_minor: 12000, currency: "GEL" } } as unknown as Purchase;
const wrap = () => render(<LangProvider><OrderAftercare purchase={purchase} /></LangProvider>);
const delivered = { order_id: "o1", status: "delivered", events: [] };

describe("OrderAftercare claims", () => {
  it("delivered + no claims: report damage; filing is async (202) and the poll shows progress", async () => {
    apiMock.tracking.mockResolvedValue(delivered);
    apiMock.claimsFor.mockResolvedValueOnce([]).mockResolvedValue([{ claim_id: "c1", order_id: "o1", kind: "damaged", status: "assessing", created_at: "2026-12-06T10:00:00Z" }]);
    apiMock.submitClaim.mockResolvedValue({ claim_id: "c1", status: "received" });
    wrap();
    fireEvent.click(await screen.findByTestId("report-damage"));
    const file = new File([new Uint8Array([1, 2, 3])], "p.png", { type: "image/png" });
    fireEvent.change(screen.getByLabelText("ფოტო"), { target: { files: [file] } });
    fireEvent.click(screen.getByRole("button", { name: "განაცხადის გაგზავნა" }));
    await waitFor(() => expect(apiMock.submitClaim).toHaveBeenCalled());
    expect(await screen.findByTestId("claim-progress")).toBeTruthy();
    expect(screen.queryByTestId("report-damage")).toBeNull();
  });

  it("not delivered: no report button", async () => {
    apiMock.tracking.mockResolvedValue({ ...delivered, status: "shipped" });
    apiMock.claimsFor.mockResolvedValue([]);
    wrap();
    await screen.findByTestId("tracking");
    expect(screen.queryByTestId("report-damage")).toBeNull();
  });

  it("auto-refunded shows the outcome with the refunded amount; disputed shows the store's reason", async () => {
    apiMock.tracking.mockResolvedValue(delivered);
    apiMock.claimsFor.mockResolvedValue([
      { claim_id: "c2", order_id: "o1", kind: "damaged", status: "disputed", store_reason_ka: "სხვა ნივთია", created_at: "2026-12-06T11:00:00Z" },
      { claim_id: "c1", order_id: "o1", kind: "damaged", status: "auto_refunded", created_at: "2026-12-06T10:00:00Z" },
    ]);
    wrap();
    await waitFor(() => expect(screen.getAllByTestId("claim")).toHaveLength(2));
    expect(screen.getByTestId("claim-refund").textContent).toContain("120.00 ₾");
    expect(screen.getAllByTestId("claim")[0].textContent).toContain("სხვა ნივთია");
  });
});
