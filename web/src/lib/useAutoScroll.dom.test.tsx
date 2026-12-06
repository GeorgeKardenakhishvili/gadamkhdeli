import { useLayoutEffect } from "react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { useAutoScroll } from "./useAutoScroll";

// jsdom has no layout: give the box a fixed height and a content height that grows with items.
const BOX = 400;
const ROW = 100;

function Harness({ items, run }: { items: number; run: string }) {
  const { ref, following, jumpToBottom } = useAutoScroll<HTMLDivElement>([items], run);
  // Layout effects run before the hook's passive effects, so the fake geometry is in place.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    Object.defineProperty(el, "clientHeight", { configurable: true, get: () => BOX });
    Object.defineProperty(el, "scrollHeight", { configurable: true, get: () => el.childElementCount * ROW });
  }, [ref]);
  return (
    <div>
      <div data-testid="box" ref={ref}>
        {Array.from({ length: items }, (_, i) => (
          <p key={i}>{i}</p>
        ))}
      </div>
      {!following && (
        <button type="button" onClick={jumpToBottom}>
          jump
        </button>
      )}
    </div>
  );
}

const box = () => screen.getByTestId("box");
const scrollTo = (top: number) => {
  box().scrollTop = top;
  fireEvent.scroll(box());
};

afterEach(cleanup);

describe("useAutoScroll", () => {
  it("pins to the bottom as items arrive", () => {
    const { rerender } = render(<Harness items={3} run="r1" />);
    rerender(<Harness items={10} run="r1" />);
    expect(box().scrollTop).toBe(10 * ROW);
  });

  it("stops following when the user scrolls up, shows jump, and resumes on jump", () => {
    const { rerender } = render(<Harness items={10} run="r1" />);
    scrollTo(0); // user scrolls to the top to read
    rerender(<Harness items={12} run="r1" />);
    expect(box().scrollTop).toBe(0); // not yanked away
    fireEvent.click(screen.getByText("jump"));
    expect(box().scrollTop).toBe(12 * ROW);
    expect(screen.queryByText("jump")).toBeNull();
    rerender(<Harness items={14} run="r1" />);
    expect(box().scrollTop).toBe(14 * ROW);
  });

  it("resumes following when the user scrolls back near the bottom", () => {
    const { rerender } = render(<Harness items={10} run="r1" />);
    scrollTo(0);
    scrollTo(10 * ROW - BOX - 50); // within the threshold
    rerender(<Harness items={11} run="r1" />);
    expect(box().scrollTop).toBe(11 * ROW);
  });

  it("a new run always starts following again", () => {
    const { rerender } = render(<Harness items={10} run="r1" />);
    scrollTo(0);
    act(() => {
      rerender(<Harness items={1} run="r2" />);
    });
    rerender(<Harness items={8} run="r2" />);
    expect(box().scrollTop).toBe(8 * ROW);
  });
});
