"use client";
import { useCallback, useEffect, useRef, useState, type RefObject } from "react";

/** Distance (px) from the bottom within which the view counts as "following" new content. */
export const STICK_THRESHOLD_PX = 96;

export function isNearBottom(
  el: Pick<HTMLElement, "scrollTop" | "scrollHeight" | "clientHeight">,
  threshold = STICK_THRESHOLD_PX,
): boolean {
  return el.scrollHeight - el.scrollTop - el.clientHeight <= threshold;
}

export interface AutoScroll<T extends HTMLElement> {
  /** Attach to the scrollable container. */
  ref: RefObject<T | null>;
  /** False while the user has scrolled up to read; new content then does not move the view. */
  following: boolean;
  /** Scroll to the newest content and follow again. */
  jumpToBottom: () => void;
}

/**
 * Keeps a scrollable container pinned to its bottom while content grows, for any reason: new
 * items (deps), late layout growth (ResizeObserver on the children) or DOM changes
 * (MutationObserver). If the user scrolls up it stops following until they scroll back down or
 * call jumpToBottom. A new resetKey (e.g. a new run) always starts following again.
 * Scrolls only the container, never the page.
 */
export function useAutoScroll<T extends HTMLElement>(
  deps: readonly unknown[],
  resetKey?: unknown,
): AutoScroll<T> {
  const ref = useRef<T | null>(null);
  const followingRef = useRef(true);
  const [following, setFollowing] = useState(true);

  const setFollow = useCallback((v: boolean) => {
    if (followingRef.current !== v) {
      followingRef.current = v;
      setFollowing(v);
    }
  }, []);

  const pin = useCallback(() => {
    const el = ref.current;
    if (el && followingRef.current) el.scrollTop = el.scrollHeight;
  }, []);

  const jumpToBottom = useCallback(() => {
    setFollow(true);
    pin();
  }, [pin, setFollow]);

  // Track the user's intent from scroll position.
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const onScroll = () => {
      setFollow(isNearBottom(el));
    };
    el.addEventListener("scroll", onScroll, { passive: true });
    return () => el.removeEventListener("scroll", onScroll);
  }, [setFollow]);

  // Follow growth that does not change deps (images, expanding details, fonts, re-layout).
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(() => pin()) : null;
    const observeChildren = () => {
      if (!ro) return;
      ro.disconnect();
      ro.observe(el);
      for (const c of Array.from(el.children)) ro.observe(c);
    };
    observeChildren();
    const mo =
      typeof MutationObserver !== "undefined"
        ? new MutationObserver(() => {
            observeChildren();
            pin();
          })
        : null;
    mo?.observe(el, { childList: true, subtree: true, characterData: true });
    return () => {
      ro?.disconnect();
      mo?.disconnect();
    };
  }, [pin]);

  // A new run / conversation starts following again.
  useEffect(() => {
    setFollow(true);
    pin();
  }, [resetKey, pin, setFollow]);

  // New items.
  useEffect(() => {
    pin();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { ref, following, jumpToBottom };
}
