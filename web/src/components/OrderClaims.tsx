"use client";
import { useState } from "react";
import type { Claim, Purchase, Tracking } from "@/types/contracts";
import { api, ApiError } from "@/lib/api";
import { canReportDamage, isClaimSettled } from "@/lib/claims";
import { usePoll } from "@/lib/hooks";
import { formatMoney } from "@/lib/money";
import { claimStatusKey, claimTone, purchaseTone } from "@/lib/status";
import { AssessmentCard, ClaimTimeline, RoutingReasons } from "./ClaimBits";
import { useLang } from "./LangProvider";
import { Badge, Button, ErrorNote, inputCls } from "./ui";

const PHOTO_TYPES = ["image/png", "image/jpeg", "image/webp"];
const MAX_PHOTO = 5 * 1024 * 1024;

function TrackingView({ data }: { data: Tracking }) {
  const { t } = useLang();
  return (
    <div className="space-y-2 rounded-xl bg-paper p-3 text-sm" data-testid="tracking">
      <div className="flex items-center justify-between">
        <b>{t("o_tracking")}</b>
        <Badge tone={data.status === "delivered" ? "green" : data.status === "canceled" ? "red" : "blue"}>{data.status}</Badge>
      </div>
      <ol className="space-y-1 border-l-2 border-line pl-3">
        {(data.events ?? []).map((e, i) => (
          <li key={i} className="text-xs">
            <span className="font-semibold">{e.status}</span>
            {e.note ? <span className="text-muted"> · {e.note}</span> : null}
          </li>
        ))}
      </ol>
    </div>
  );
}

function Spinner() {
  return <span className="inline-block h-3.5 w-3.5 animate-spin rounded-full border-2 border-info border-t-transparent" aria-hidden />;
}

function ClaimView({ c, purchase, onRefresh }: { c: Claim; purchase: Purchase; onRefresh: () => void }) {
  const { t } = useLang();
  const key = claimStatusKey(c.status);
  const working = c.status === "received" || c.status === "assessing";
  const refundShown = ["auto_refunded", "refunded", "refunding", "store_accepted"].includes(c.status);
  const outcome: Record<string, string> = {
    auto_refunded: t("o_claim_outcome_auto"),
    awaiting_store: t("o_claim_outcome_awaiting"),
    refunding: t("o_claim_outcome_refunding"),
    store_accepted: t("o_claim_outcome_refunding"),
    refunded: t("o_claim_outcome_refunded"),
    disputed: t("o_claim_outcome_disputed"),
    needs_review: t("o_claim_outcome_review"),
  };
  return (
    <div className="space-y-3 rounded-xl border border-line p-3 text-sm" data-testid="claim" data-status={c.status}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <b>{t("o_claim")}</b>
          <Badge tone={claimTone(c.status)}>{key ? t(key) : c.status}</Badge>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-[10px] text-muted">{c.claim_id}</span>
          {!isClaimSettled(c.status) && (
            <Button variant="ghost" className="!px-2 !py-1 text-xs" onClick={onRefresh}>
              {t("st_refresh_now")}
            </Button>
          )}
        </div>
      </div>
      <ClaimTimeline claim={c} />
      {working ? (
        <p className="flex items-center gap-2 rounded-lg bg-info-soft px-3 py-2 text-info" data-testid="claim-progress">
          <Spinner /> {t("o_claim_assessing")}
        </p>
      ) : (
        outcome[c.status] && (
          <p className={`rounded-lg px-3 py-2 ${c.status === "disputed" ? "bg-danger-soft text-danger" : c.status === "needs_review" ? "bg-amber-soft text-amber" : c.status === "awaiting_store" ? "bg-info-soft text-info" : "bg-brand-soft text-brand"}`} data-testid="claim-outcome">
            {outcome[c.status]}
          </p>
        )
      )}
      {refundShown && (
        <div className="flex flex-wrap items-center gap-2" data-testid="claim-refund">
          <span className="text-muted">{t("o_claim_refund")}:</span>
          <span className="num font-bold">{formatMoney(purchase.refunded)}</span>
          <Badge tone={purchaseTone(purchase.status)}>{purchase.status}</Badge>
        </div>
      )}
      {c.status === "disputed" && c.store_reason_ka && (
        <div className="rounded-lg border border-danger/25 p-2">
          <div className="text-xs text-muted">{t("st_store_reason")}</div>
          <div>{c.store_reason_ka}</div>
        </div>
      )}
      {c.review_reason && <p className="text-xs text-muted">{c.review_reason}</p>}
      {c.assessment && <AssessmentCard a={c.assessment} compact />}
      {(c.routing_reasons ?? []).length > 0 && (
        <details>
          <summary className="cursor-pointer text-xs font-semibold">{t("o_claim_why")}</summary>
          <div className="mt-2">
            <RoutingReasons hits={c.routing_reasons} title={t("o_claim_why")} />
          </div>
        </details>
      )}
    </div>
  );
}

function ReportDamage({ orderId, onFiled }: { orderId: string; onFiled: () => void }) {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileOk = !!file && PHOTO_TYPES.includes(file.type) && file.size <= MAX_PHOTO;

  async function submit() {
    if (!file || !fileOk) return;
    setError(null);
    setBusy(true);
    const fd = new FormData();
    fd.set("order_id", orderId);
    fd.set("kind", "damaged");
    fd.set("note_ka", note);
    fd.set("photo", file);
    try {
      // 202 (async) or 201 (sync): either way the claims poll below shows progress until it settles.
      await api.submitClaim(fd);
      setOpen(false);
      setFile(null);
      setNote("");
      onFiled();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <Button variant="danger" data-testid="report-damage" onClick={() => setOpen(true)}>
        {t("o_claim_report")}
      </Button>
    );
  }
  return (
    <div className="space-y-2 rounded-xl border border-danger/25 bg-danger-soft/30 p-3 text-sm" data-testid="claim-form">
      <b>{t("o_claim_report")}</b>
      <p className="text-xs text-muted">{t("o_claim_hint")}</p>
      <input
        type="file"
        accept={PHOTO_TYPES.join(",")}
        aria-label={t("o_claim_photo")}
        disabled={busy}
        onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        className="block text-xs"
      />
      {file && !fileOk && <p className="text-xs text-danger">{t("o_claim_photo_required")}</p>}
      <textarea className={inputCls} rows={2} maxLength={1000} placeholder={t("o_claim_note")} value={note} disabled={busy} onChange={(e) => setNote(e.target.value)} />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="danger" disabled={!fileOk || busy} onClick={submit}>
          {busy ? (
            <span className="flex items-center gap-2">
              <Spinner /> {t("o_claim_send")}
            </span>
          ) : (
            t("o_claim_send")
          )}
        </Button>
        <Button variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
          {t("cancel")}
        </Button>
      </div>
      {busy && (
        <p className="flex items-center gap-2 text-xs text-info">
          <Spinner /> {t("o_claim_assessing")}
        </p>
      )}
      <ErrorNote message={error} />
    </div>
  );
}

/** Delivery tracking + damage claims of one order (D11). */
export function OrderAftercare({ purchase }: { purchase: Purchase }) {
  const orderId = purchase.order_id!;
  const tracking = usePoll(() => api.tracking(orderId), 8000);
  const claims = usePoll(() => api.claimsFor(orderId), 3000);
  const list = [...(claims.data ?? [])].sort((a, b) => b.created_at.localeCompare(a.created_at));
  const refresh = () => {
    void api
      .claimsTick()
      .catch(() => undefined)
      .then(() => claims.reload());
  };
  return (
    <>
      {tracking.data && <TrackingView data={tracking.data} />}
      {list.map((c) => (
        <ClaimView key={c.claim_id} c={c} purchase={purchase} onRefresh={refresh} />
      ))}
      {claims.data !== null && canReportDamage(tracking.data?.status, claims.data) && <ReportDamage orderId={orderId} onFiled={() => void claims.reload()} />}
    </>
  );
}
