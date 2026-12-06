import { describe, expect, it } from "vitest";
import { attachRun, CHAT_STATE_KEY, canStartDraft, loadChat, saveChat, type ChatState } from "./chatState";

function mem(): Storage {
  const m = new Map<string, string>();
  return {
    getItem: (k) => m.get(k) ?? null,
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k),
    clear: () => m.clear(),
    key: () => null,
    get length() {
      return m.size;
    },
  };
}

describe("chat state", () => {
  it("survives a round trip through storage (leaving the page loses nothing)", () => {
    const s = mem();
    const state: ChatState = { sessionId: "s1", msgs: [{ role: "user", text: "macbook" }], runId: "run-1" };
    saveChat(s, state);
    expect(loadChat(s, null)).toEqual(state);
  });

  it("starts fresh on empty or corrupted storage", () => {
    const s = mem();
    expect(loadChat(s, null).msgs).toEqual([]);
    s.setItem(CHAT_STATE_KEY, "{not json");
    const st = loadChat(s, null);
    expect(st.msgs).toEqual([]);
    expect(st.sessionId).toBeTruthy();
  });

  it("a run started on another page takes over the timeline; junk ids are ignored", () => {
    const s = mem();
    saveChat(s, { sessionId: "s1", msgs: [], runId: "old" });
    expect(loadChat(s, "run-new").runId).toBe("run-new");
    expect(loadChat(s, "../../x").runId).toBe("old");
  });

  it("a second draft can be signed after the first run finished (the reported bug)", () => {
    let st: ChatState = {
      sessionId: "s1",
      msgs: [
        { role: "agent", text: "draft 1", mandateId: "im-1" },
        { role: "agent", text: "draft 2", mandateId: "im-2" },
      ],
      runId: null,
    };
    st = attachRun(st, 0, "im-1", "run-1");
    expect(canStartDraft(st.msgs[0], null)).toBe(false);
    expect(canStartDraft(st.msgs[1], null)).toBe(true);
    expect(canStartDraft(st.msgs[1], 0)).toBe(false);
    st = attachRun(st, 1, "im-2", "run-2");
    expect(st.runId).toBe("run-2");
    expect(st.msgs[1].runId).toBe("run-2");
  });
});
