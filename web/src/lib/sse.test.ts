import { describe, expect, it } from "vitest";
import { auditEventFromSSE, parseSSE, SSEParser } from "./sse";

describe("SSE parsing", () => {
  it("parses event, id and data", () => {
    const m = parseSSE('id: 3\nevent: audit\ndata: {"seq":3}\n\n');
    expect(m).toEqual([{ event: "audit", id: "3", data: '{"seq":3}' }]);
  });
  it("handles chunks split mid-line, comments, CRLF and multi-line data", () => {
    const p = new SSEParser();
    expect(p.feed("event: run_started\nda")).toEqual([]);
    expect(p.feed("ta: a\r\ndata: b\r\n\r\n: keepalive\n\nevent: x\ndata: 1\n\n")).toEqual([
      { event: "run_started", data: "a\nb", id: undefined },
      { event: "x", data: "1", id: undefined },
    ]);
  });
  it("defaults the event name to message", () => {
    expect(parseSSE("data: hi\n\n")[0].event).toBe("message");
  });
});

describe("audit SSE messages", () => {
  it("ignores ping keep-alives and rows without a finite seq", () => {
    const msgs = parseSSE(
      'event: ping\ndata: {}\n\nevent: audit\nid: 7\ndata: {"seq":7,"type":"other"}\n\n' +
        'event: audit\ndata: {"type":"x"}\n\nevent: audit\ndata: not-json\n\nevent: audit\ndata: {"seq":"NaN"}\n\n',
    );
    const rows = msgs.map((m) => auditEventFromSSE<{ seq: number }>(m)).filter((e) => e !== null);
    expect(rows).toEqual([{ seq: 7, type: "other" }]);
    // the resume cursor computed from accepted rows stays a finite number
    const lastSeq = Math.max(0, ...rows.map((e) => e.seq));
    expect(Number.isFinite(lastSeq)).toBe(true);
    expect(lastSeq).toBe(7);
  });
  it("a ping alone yields nothing", () => {
    expect(auditEventFromSSE({ event: "ping", data: "{}" })).toBeNull();
  });
});
