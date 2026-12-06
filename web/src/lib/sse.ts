export interface SSEMessage {
  event: string;
  data: string;
  id?: string;
}

/** Incremental text/event-stream parser. Feed chunks, get complete messages. */
export class SSEParser {
  private buf = "";
  private event = "";
  private data: string[] = [];
  private id: string | undefined;

  feed(chunk: string): SSEMessage[] {
    this.buf += chunk;
    const out: SSEMessage[] = [];
    let idx: number;
    while ((idx = this.buf.search(/\r\n|\n|\r/)) !== -1) {
      const m = /^(\r\n|\n|\r)/.exec(this.buf.slice(idx))!;
      const line = this.buf.slice(0, idx);
      // a lone trailing "\r" might be the first half of "\r\n"; wait for more data
      if (m[0] === "\r" && idx + 1 === this.buf.length) break;
      this.buf = this.buf.slice(idx + m[0].length);
      if (line === "") {
        if (this.data.length) {
          out.push({ event: this.event || "message", data: this.data.join("\n"), id: this.id });
        }
        this.event = "";
        this.data = [];
        continue;
      }
      if (line.startsWith(":")) continue;
      const c = line.indexOf(":");
      const field = c === -1 ? line : line.slice(0, c);
      let value = c === -1 ? "" : line.slice(c + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "event") this.event = value;
      else if (field === "data") this.data.push(value);
      else if (field === "id") this.id = value;
    }
    return out;
  }
}

export function parseSSE(text: string): SSEMessage[] {
  return new SSEParser().feed(text.endsWith("\n") ? text : text + "\n\n");
}

/** Consume an SSE endpoint with fetch streaming. Resolves when the stream ends or is aborted. */
export async function consumeSSE(
  url: string,
  onMessage: (m: SSEMessage) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(url, { headers: { accept: "text/event-stream" }, signal, cache: "no-store" });
  if (!res.ok || !res.body) throw new Error(`SSE ${res.status}`);
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  const parser = new SSEParser();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    for (const m of parser.feed(value)) onMessage(m);
  }
}

/** Minimal shape check for an audit row arriving over SSE. */
export interface SeqEvent {
  seq: number;
}

/**
 * Parse an audit SSE message. Only `event: audit` carries a row; keep-alive `event: ping`
 * (data `{}`) and anything without a finite integer `seq` is ignored, so it can never become
 * a blank row or poison the resume cursor (after_seq=NaN -> 422 -> reconnect loop).
 */
export function auditEventFromSSE<T extends SeqEvent>(m: SSEMessage): T | null {
  if (m.event !== "audit") return null;
  try {
    const ev = JSON.parse(m.data) as T;
    return ev && typeof ev === "object" && Number.isInteger(ev.seq) && Number.isFinite(ev.seq) ? ev : null;
  } catch {
    return null;
  }
}
