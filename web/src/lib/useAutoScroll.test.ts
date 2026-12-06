import { describe, expect, it } from "vitest";
import { isNearBottom, STICK_THRESHOLD_PX } from "./useAutoScroll";

describe("isNearBottom", () => {
  const el = (scrollTop: number) => ({ scrollTop, scrollHeight: 1000, clientHeight: 400 });

  it("follows when scrolled to the bottom", () => {
    expect(isNearBottom(el(600))).toBe(true);
  });

  it("keeps following within the threshold", () => {
    expect(isNearBottom(el(600 - STICK_THRESHOLD_PX))).toBe(true);
  });

  it("stops following once the user scrolls up past the threshold", () => {
    expect(isNearBottom(el(600 - STICK_THRESHOLD_PX - 1))).toBe(false);
    expect(isNearBottom(el(0))).toBe(false);
  });

  it("treats content shorter than the box as at-bottom", () => {
    expect(isNearBottom({ scrollTop: 0, scrollHeight: 300, clientHeight: 400 })).toBe(true);
  });
});
