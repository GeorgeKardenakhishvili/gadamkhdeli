import type { ChatReply } from "@/types/contracts";

/** One chat bubble. `runId` is set once this message's mandate has a run (started here or elsewhere). */
export interface ChatMsg {
  role: "user" | "agent";
  text: string;
  reply?: ChatReply;
  mandateId?: string | null;
  runId?: string | null;
}

export interface ChatState {
  sessionId: string;
  msgs: ChatMsg[];
  runId: string | null;
}

export const CHAT_STATE_KEY = "chat-state-v1";

function newSessionId(): string {
  return crypto.randomUUID();
}

export function emptyChat(): ChatState {
  return { sessionId: newSessionId(), msgs: [], runId: null };
}

/** Restores the chat from sessionStorage so leaving the page (e.g. to sign on /mandates) loses nothing. */
export function loadChat(storage: Pick<Storage, "getItem"> | null, runParam: string | null): ChatState {
  let state = emptyChat();
  try {
    const raw = storage?.getItem(CHAT_STATE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<ChatState>;
      if (typeof parsed.sessionId === "string" && Array.isArray(parsed.msgs)) {
        state = {
          sessionId: parsed.sessionId,
          msgs: parsed.msgs,
          runId: typeof parsed.runId === "string" ? parsed.runId : null,
        };
      }
    }
  } catch {
    /* corrupted storage: start fresh */
  }
  // A run started on another page (/?run=...) takes over the timeline.
  if (runParam && /^[A-Za-z0-9_-]{1,80}$/.test(runParam)) state = { ...state, runId: runParam };
  return state;
}

export function saveChat(storage: Pick<Storage, "setItem"> | null, state: ChatState): void {
  try {
    storage?.setItem(CHAT_STATE_KEY, JSON.stringify(state));
  } catch {
    /* quota or private mode: the chat still works, it just won't survive navigation */
  }
}

/** A draft can be (re)started unless it already has a run or something is being signed. */
export function canStartDraft(m: ChatMsg, signing: number | null): boolean {
  return signing === null && !m.runId;
}

/** Marks message `idx` as owning `runId` (with its mandate id) and makes that run the live one. */
export function attachRun(state: ChatState, idx: number, mandateId: string, runId: string): ChatState {
  return {
    ...state,
    runId,
    msgs: state.msgs.map((x, i) => (i === idx ? { ...x, mandateId, runId } : x)),
  };
}
