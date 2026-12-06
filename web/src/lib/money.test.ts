import { describe, expect, it } from "vitest";
import { formatGel, formatMoney, parseGelToMinor } from "./money";

describe("formatGel", () => {
  it("formats tetri as GEL with space thousands", () => {
    expect(formatGel(239900)).toBe("2 399.00 ₾");
    expect(formatGel(5)).toBe("0.05 ₾");
    expect(formatGel(123456789)).toBe("1 234 567.89 ₾");
    expect(formatGel(0)).toBe("0.00 ₾");
  });
  it("handles negatives and Money", () => {
    expect(formatGel(-1050)).toBe("-10.50 ₾");
    expect(formatMoney({ amount_minor: 250000, currency: "GEL" })).toBe("2 500.00 ₾");
    expect(formatMoney(null)).toBe("—");
  });
});

describe("parseGelToMinor", () => {
  it("parses user input into integers", () => {
    expect(parseGelToMinor("2500")).toBe(250000);
    expect(parseGelToMinor("2 399,5")).toBe(239950);
    expect(parseGelToMinor("abc")).toBeNull();
    expect(parseGelToMinor("1.234")).toBeNull();
  });
});
