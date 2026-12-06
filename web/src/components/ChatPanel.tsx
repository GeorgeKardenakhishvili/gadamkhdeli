"use client";
import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { signIntentFlow } from "@/lib/flows";
import { useRunEvents } from "@/lib/hooks";
import { withUserSigner } from "@/lib/signer";
import { HoldStep } from "./HoldStep";
import { IntentSummary } from "./IntentSummary";
import { useLang } from "./LangProvider";
import { RunTimeline } from "./RunTimeline";
import { useAutoScroll } from "@/lib/useAutoScroll";
import { attachRun, canStartDraft, emptyChat, loadChat, saveChat, type ChatMsg, type ChatState } from "@/lib/chatState";
import { SignerBadge } from "./SignerBadge";
import { Button, Card, ErrorNote, inputCls } from "./ui";

const TERMINAL_TYPES = ["run_finished", "run_exhausted", "run_failed"];

function initialChat(): ChatState {
  // Rendered client-only (see ChatPanelClient), so window is available here.
  const run = new URLSearchParams(window.location.search).get("run");
  // Consume ?run= once, so a later reload does not jump back to that old run.
  if (run) window.history.replaceState(null, "", window.location.pathname);
  return loadChat(window.sessionStorage, run);
}

export function ChatPanel() {
  const { t } = useLang();
  const [chat, setChat] = useState<ChatState>(initialChat);
  const { msgs, runId } = chat;
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signing, setSigning] = useState<number | null>(null);
  const inFlight = useRef(false); // blocks a double click before `signing` re-renders
  const { events, done } = useRunEvents(runId);
  // Persist so a trip to /mandates or /approvals does not wipe the conversation.
  useEffect(() => {
    saveChat(window.sessionStorage, chat);
  }, [chat]);
  const terminal = events.find((e) => TERMINAL_TYPES.includes(e.type)) ?? null;
  const runEnded = done || terminal !== null;
  // A run started elsewhere (/mandates -> /?run=) belongs to no chat message: show its outcome on its own.
  const orphanRun = runId !== null && !msgs.some((m) => m.runId === runId);
  // Each panel scrolls inside itself and follows new content unless the user scrolled up.
  const { ref: chatRef } = useAutoScroll<HTMLDivElement>([msgs]);
  const {
    ref: timelineRef,
    following: timelineFollowing,
    jumpToBottom: timelineJump,
  } = useAutoScroll<HTMLDivElement>([events.length], runId);

  async function send() {
    const text = input.trim();
    if (!text || busy) return;
    setInput("");
    setError(null);
    setBusy(true);
    setChat((c) => ({ ...c, msgs: [...c.msgs, { role: "user", text }] }));
    try {
      const reply = await api.chat({ session_id: chat.sessionId, message: text });
      const msg: ChatMsg = { role: "agent", text: reply.text_ka, reply, mandateId: reply.intent_mandate_id };
      setChat((c) => ({ ...c, msgs: [...c.msgs, msg] }));
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    } finally {
      setBusy(false);
    }
  }

  function newTask() {
    setChat(emptyChat());
    setInput("");
    setError(null);
    window.history.replaceState(null, "", window.location.pathname);
  }

  async function signAndRun(idx: number) {
    const m = msgs[idx];
    const draft = m.reply?.intent_draft;
    if (!draft || inFlight.current) return;
    inFlight.current = true;
    setSigning(idx);
    setError(null);
    try {
      let id = m.mandateId;
      let status = "draft";
      if (id) {
        try {
          // The mandate may already be signed (e.g. on the Mandates page): then just run it.
          status = (await api.getIntent(id)).status ?? "draft";
        } catch (e) {
          // A chat restored after a stack reset points at a mandate control no longer has.
          if (!(e instanceof ApiError && e.status === 404)) throw e;
          id = null;
        }
      }
      if (!id) id = (await api.createIntent(draft)).mandate.id;
      const mandateId = id;
      if (status === "draft") await withUserSigner((s) => signIntentFlow(api, s, mandateId));
      const run = await api.createRun(mandateId);
      setChat((c) => attachRun(c, idx, mandateId, run.run_id));
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    } finally {
      inFlight.current = false;
      setSigning(null);
    }
  }

  const outcome = runEnded ? (
    <div className="space-y-1 rounded-xl border border-line bg-white/70 p-3" data-testid="chat-run-outcome">
      <p>{terminal?.type === "run_finished" ? terminal.text_ka || t("chat_run_ok") : terminal?.text_ka || t("error_generic")}</p>
      <p className="text-xs text-muted">{t("chat_retry_hint")}</p>
    </div>
  ) : null;

  return (
    <div className="grid gap-5 lg:grid-cols-[1.1fr_1fr]">
      <Card className="flex h-[calc(100dvh-13rem)] min-h-[26rem] flex-col">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-lg font-bold">{t("chat_title")}</h2>
          <div className="flex items-center gap-2">
            {msgs.length > 0 && (
              <Button variant="ghost" onClick={newTask} disabled={busy || signing !== null} data-testid="chat-new-task">
                {t("chat_new_task")}
              </Button>
            )}
            <SignerBadge />
          </div>
        </div>
        <div ref={chatRef} className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1" data-testid="chat-log">
          {msgs.length === 0 && <p className="text-sm text-muted">{t("chat_hint")}</p>}
          {msgs.map((m, i) => (
            <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
              <div
                className={`max-w-[88%] space-y-3 rounded-2xl px-4 py-2.5 text-sm ${
                  m.role === "user" ? "bg-ink text-white" : "border border-line bg-white"
                }`}
              >
                <div className="text-[11px] opacity-60">{m.role === "user" ? t("chat_you") : t("chat_agent")}</div>
                <p className="whitespace-pre-wrap">{m.text}</p>
                {m.reply?.intent_draft && (
                  <div className="space-y-3 rounded-xl border border-brand/30 bg-brand-soft/50 p-3" data-testid="intent-draft-card">
                    <div className="text-xs font-bold uppercase tracking-wide text-brand">{t("draft_title")}</div>
                    <IntentSummary d={m.reply.intent_draft} />
                    <Button onClick={() => signAndRun(i)} disabled={!canStartDraft(m, signing)}>
                      {signing === i ? t("signing") : m.runId ? t("chat_run_started") : t("sign_and_run")}
                    </Button>
                    {/* D12: after signing, the one human payment step (authorise the hold once). */}
                    {m.runId && m.mandateId && <HoldStep intentId={m.mandateId} />}
                  </div>
                )}
                {m.runId && m.runId === runId && outcome}
              </div>
            </div>
          ))}
          {orphanRun && outcome && (
            <div className="flex justify-start">
              <div className="max-w-[88%] rounded-2xl border border-line bg-white px-4 py-2.5 text-sm">
                <div className="text-[11px] opacity-60">{t("chat_agent")}</div>
                {outcome}
              </div>
            </div>
          )}
        </div>
        <ErrorNote message={error} />
        <form
          className="mt-3 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void send();
          }}
        >
          <input
            className={inputCls}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={t("chat_placeholder")}
            aria-label={t("chat_placeholder")}
          />
          <Button type="submit" disabled={busy || !input.trim()}>
            {t("chat_send")}
          </Button>
        </form>
      </Card>
      <Card className="relative flex h-[calc(100dvh-13rem)] min-h-[26rem] flex-col">
        <h2 className="mb-3 text-lg font-bold">{t("timeline")}</h2>
        <div
          ref={timelineRef}
          className="min-h-0 flex-1 overflow-y-auto overscroll-contain pr-1"
          data-testid="run-timeline"
        >
          <RunTimeline events={events} />
        </div>
        {!timelineFollowing && events.length > 0 && (
          <button
            type="button"
            onClick={timelineJump}
            className="absolute bottom-4 left-1/2 -translate-x-1/2 rounded-full bg-ink px-4 py-1.5 text-xs font-semibold text-white shadow-lg"
            data-testid="timeline-jump"
          >
            ↓ {t("new_steps")}
          </button>
        )}
      </Card>
    </div>
  );
}
