"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import type { IntentRecord } from "@/types/contracts";
import { api, ApiError } from "@/lib/api";
import { signIntentFlow } from "@/lib/flows";
import { usePoll } from "@/lib/hooks";
import { withUserSigner } from "@/lib/signer";
import { intentTone } from "@/lib/status";
import { HoldStep } from "./HoldStep";
import { IntentSummary } from "./IntentSummary";
import { useLang } from "./LangProvider";
import { MandateForm } from "./MandateForm";
import { SignerBadge } from "./SignerBadge";
import { Badge, Button, Card, ErrorNote, MockBadge, PageTitle } from "./ui";

export function MandateRow({ rec, onChange, setError }: { rec: IntentRecord; onChange: () => void; setError: (s: string | null) => void }) {
  const { t } = useLang();
  const m = rec.mandate;
  const [busy, setBusy] = useState(false);
  const router = useRouter();
  const status = rec.status ?? "draft";
  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <div data-testid="mandate-row" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge tone={intentTone(status)}>{status}</Badge>
            <span className="font-mono text-xs text-muted">{m.id}</span>
          </div>
          <div className="flex gap-2">
            {status === "draft" && (
              <Button disabled={busy} onClick={() => act(() => withUserSigner((s) => signIntentFlow(api, s, m.id)))}>
                {t("m_sign")}
              </Button>
            )}
            {(status === "active" || status === "watching") && (
              <Button variant="danger" disabled={busy} onClick={() => act(() => api.revokeIntent(m.id))}>
                {t("m_revoke")}
              </Button>
            )}
            {rec.open_purchase_id ? (
              <Link
                href="/approvals"
                className="rounded-xl border border-amber/40 bg-amber-soft px-3 py-1.5 text-sm font-semibold text-amber"
                data-testid="mandate-open-purchase"
              >
                {t("m_open_purchase")} →
              </Link>
            ) : (
              status === "active" &&
              m.mode !== "watch" && (
                <Button
                  variant="ghost"
                  disabled={busy}
                  onClick={() =>
                    act(async () => {
                      // Follow the run live in the chat timeline.
                      const run = await api.createRun(m.id);
                      router.push(`/?run=${encodeURIComponent(run.run_id)}`);
                    })
                  }
                >
                  {t("m_run")}
                </Button>
              )
            )}
          </div>
        </div>
        <IntentSummary d={m} />
        {m.mode !== "watch" && status !== "draft" && status !== "discarded" && <HoldStep intentId={m.id} compact />}
        {m.watch && (
          <div className="grid grid-cols-3 gap-3 rounded-xl bg-info-soft p-3 text-xs" data-testid="watch-info">
            <div>
              <div className="text-muted">{t("m_last_check")}</div>
              <div className="num font-semibold">{new Date(rec.updated_at).toLocaleTimeString()}</div>
            </div>
            <div>
              <div className="text-muted">{t("m_next_check")}</div>
              <div className="num font-semibold">
                {new Date(Date.parse(rec.updated_at) + m.watch.check_interval_s * 1000).toLocaleTimeString()}
              </div>
            </div>
            <div>
              <div className="text-muted">{t("m_watch_until")}</div>
              <div className="num font-semibold">{new Date(m.watch.watch_until).toLocaleString()}</div>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}

export function MandatesPanel() {
  const { t } = useLang();
  const { data, reload, error: loadErr, loading } = usePoll(() => api.listIntents(), 5000);
  const [error, setError] = useState<string | null>(null);
  const [tickMsg, setTickMsg] = useState<string | null>(null);
  return (
    <>
      <PageTitle
        aside={
          <div className="flex items-center gap-3">
            <SignerBadge />
            <Button
              variant="ghost"
              onClick={() =>
                api.adminDemo("watch-tick").then(() => { setTickMsg(t("admin_done")); void reload(); }).catch((e) => setError(String(e.title ?? e)))
              }
            >
              <MockBadge /> {t("m_tick")}
            </Button>
          </div>
        }
      >
        {t("mandates_title")}
      </PageTitle>
      {tickMsg && <p className="mb-2 text-xs text-brand">{tickMsg}</p>}
      <div className="grid gap-5 lg:grid-cols-[1fr_1.2fr]">
        <MandateForm onCreated={reload} />
        <div className="space-y-4">
          <ErrorNote message={error ?? loadErr} />
          {loading && <p className="text-sm text-muted">{t("loading")}</p>}
          {data && data.length === 0 && <p className="text-sm text-muted">{t("empty")}</p>}
          {data?.map((r) => <MandateRow key={r.mandate.id} rec={r} onChange={reload} setError={setError} />)}
        </div>
      </div>
    </>
  );
}
