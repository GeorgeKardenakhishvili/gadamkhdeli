"use client";
import { useEffect, useState } from "react";
import type { ApprovalRequest } from "@/types/contracts";
import { api, ApiError } from "@/lib/api";
import { decideFlow, formatCountdown, secondsLeft } from "@/lib/flows";
import { withUserSigner } from "@/lib/signer";
import { useLang } from "./LangProvider";
import { TrueCostCard } from "./TrueCostCard";
import { Badge, Button, Card, ErrorNote } from "./ui";

export function ApprovalCard({ req, onDone }: { req: ApprovalRequest; onDone: () => void }) {
  const { t } = useLang();
  const [left, setLeft] = useState(() => secondsLeft(req.expires_at));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const id = setInterval(() => setLeft(secondsLeft(req.expires_at)), 1000);
    return () => clearInterval(id);
  }, [req.expires_at]);
  const expired = req.status === "expired" || left <= 0;

  async function decide(d: "approved" | "rejected") {
    setBusy(true);
    setError(null);
    try {
      await withUserSigner((s) => decideFlow(api, s, req.id, d));
      onDone();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && typeof e.body?.approval_id === "string") {
        setError(t("ap_new_needed"));
        onDone();
      } else if (e instanceof ApiError && e.status === 422) setError(t("ap_bad_signature"));
      else if (e instanceof ApiError && e.status === 409) setError(t("ap_changed"));
      else setError(e instanceof ApiError ? e.title : t("error_generic"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className={expired ? "opacity-70" : ""}>
      <div data-testid="approval-card" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge tone="amber">{req.kind}</Badge>
            <span className="font-mono text-xs text-muted">{req.id}</span>
          </div>
          {expired ? (
            <Badge tone="red">{t("ap_expired")}</Badge>
          ) : (
            <span className="num text-sm font-semibold text-amber" data-testid="countdown">
              {t("ap_expires_in")} {formatCountdown(left)}
            </span>
          )}
        </div>

        {req.diff && req.diff.length > 0 && (
          <div>
            <h3 className="mb-1 text-sm font-semibold">{t("ap_diff")}</h3>
            <table className="w-full text-sm" data-testid="diff-table">
              <thead>
                <tr className="text-left text-xs text-muted">
                  <th className="py-1">{t("ap_field")}</th>
                  <th>{t("ap_intent")}</th>
                  <th>{t("ap_cart")}</th>
                </tr>
              </thead>
              <tbody>
                {req.diff.map((d) => (
                  <tr key={d.field} className={`border-t border-line ${d.ok ? "" : "bg-danger-soft text-danger"}`}>
                    <td className="py-1.5 pr-2 font-medium">{d.field}</td>
                    <td className="pr-2">{d.intent}</td>
                    <td className="font-semibold">{d.ok ? d.cart : `${d.cart} ✗`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {req.reasons && req.reasons.length > 0 && (
          <div>
            <h3 className="mb-1 text-sm font-semibold">{t("ap_reasons")}</h3>
            <ul className="space-y-1 text-sm">
              {req.reasons.map((r) => (
                <li key={r.rule_id} className="flex items-start gap-2">
                  <Badge tone={r.outcome === "deny" ? "red" : "amber"}>{r.rule_id}</Badge>
                  <span>{r.message_ka}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {req.true_cost && <TrueCostCard tc={req.true_cost} />}
        <ErrorNote message={error} />
        <div className="flex gap-2">
          <Button disabled={busy || expired} onClick={() => decide("approved")}>
            {t("ap_approve")}
          </Button>
          <Button variant="danger" disabled={busy || expired} onClick={() => decide("rejected")}>
            {t("ap_reject")}
          </Button>
        </div>
      </div>
    </Card>
  );
}
