"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { AuditEvent, RunEvent } from "@/types/contracts";
import { auditEventFromSSE, consumeSSE } from "./sse";

/** Poll an async loader. Stops when `stop(data)` returns true. */
export function usePoll<T>(load: () => Promise<T>, intervalMs: number, stop?: (d: T) => boolean) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const loadRef = useRef(load);
  const stopRef = useRef(stop);
  useEffect(() => {
    loadRef.current = load;
    stopRef.current = stop;
  });
  const reload = useCallback(async () => {
    try {
      const d = await loadRef.current();
      setData(d);
      setError(null);
      return d;
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const loop = async () => {
      const d = await reload();
      if (!live) return;
      if (d !== undefined && stopRef.current?.(d)) return;
      timer = setTimeout(loop, intervalMs);
    };
    loop();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [reload, intervalMs]);
  return { data, error, loading, reload };
}

const TERMINAL = ["run_finished", "run_exhausted", "run_failed"];

/** Subscribe to a run's SSE through /api/runs/{id}/events. */
export function useRunEvents(runId: string | null) {
  const [state, setState] = useState<{ id: string | null; events: RunEvent[]; done: boolean }>({
    id: null,
    events: [],
    done: false,
  });
  useEffect(() => {
    if (!runId) return;
    const ctl = new AbortController();
    consumeSSE(
      `/api/runs/${runId}/events`,
      (m) => {
        try {
          const ev = JSON.parse(m.data) as RunEvent;
          setState((prev) => {
            const base = prev.id === runId ? prev : { id: runId, events: [], done: false };
            if (base.events.some((p) => p.seq === ev.seq)) return base;
            return { ...base, events: [...base.events, ev], done: base.done || TERMINAL.includes(ev.type) };
          });
        } catch {
          /* ignore malformed */
        }
      },
      ctl.signal,
    )
      .catch(() => {})
      .finally(() => setState((prev) => (prev.id === runId ? { ...prev, done: true } : prev)));
    return () => ctl.abort();
  }, [runId]);
  const cur = state.id === runId && runId ? state : { events: [] as RunEvent[], done: false };
  return { events: cur.events, done: cur.done };
}

/** Live audit feed: initial page + SSE tail. Only `event: audit` rows are added (pings ignored). */
export function useAuditStream(initial: () => Promise<AuditEvent[]>) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [live, setLive] = useState(false);
  useEffect(() => {
    const ctl = new AbortController();
    let lastSeq = 0;
    const add = (raw: AuditEvent[]) => {
      const evs = raw.filter((e) => Number.isFinite(e?.seq));
      if (!evs.length) return;
      setEvents((prev) => {
        const seen = new Set(prev.map((e) => e.seq));
        const merged = [...prev, ...evs.filter((e) => !seen.has(e.seq))];
        merged.sort((a, b) => a.seq - b.seq);
        return merged;
      });
      lastSeq = Math.max(lastSeq, ...evs.map((e) => e.seq));
    };
    (async () => {
      try {
        add(await initial());
      } catch {
        /* shown empty */
      }
      while (!ctl.signal.aborted) {
        try {
          setLive(true);
          await consumeSSE(
            `/api/audit/stream?after_seq=${lastSeq}`,
            (m) => {
              const ev = auditEventFromSSE<AuditEvent>(m);
              if (ev) add([ev]);
            },
            ctl.signal,
          );
        } catch {
          /* reconnect */
        }
        setLive(false);
        await new Promise((r) => setTimeout(r, 2000));
      }
    })();
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return { events, live };
}
