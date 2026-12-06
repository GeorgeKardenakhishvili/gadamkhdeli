"use client";
import { useState } from "react";
import { isAllowedCheckoutUrl } from "@/lib/checkout";
import type { Purchase } from "@/types/contracts";
import { api, ApiError } from "@/lib/api";
import { formatMoney } from "@/lib/money";
import { purchaseTone } from "@/lib/status";
import { useLang } from "./LangProvider";
import { HoldStep } from "./HoldStep";
import { OrderAftercare } from "./OrderClaims";
import { TrueCostCard } from "./TrueCostCard";
import { Badge, Button, ErrorNote, MockBadge, Card } from "./ui";

const FLITT_OK = "4444555511116666";
const FLITT_DECLINE = "4444111155556666";

export function OrderCard({ initial, onChange }: { initial: Purchase; onChange?: () => void }) {
  const { t } = useLang();
  const [error, setError] = useState<string | null>(null);
  const p = initial;
  const mock = p.checkout_url?.includes("/v1/mock/checkout/");
  const urlOk =
    !!p.checkout_url &&
    (isAllowedCheckoutUrl(p.checkout_url, "") || (p as { checkout_url_allowed?: boolean }).checkout_url_allowed === true);
  const canPay = (p.status === "authorized" || p.status === "payment_pending") && !!p.checkout_url;
  return (
    <Card>
      <div className="space-y-3" data-testid="order-card" data-status={p.status}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge tone={purchaseTone(p.status)}>{p.status}</Badge>
            <span className="font-mono text-xs text-muted">{p.purchase_id}</span>
            {mock && <MockBadge />}
          </div>
          <span className="num text-xl font-extrabold">{formatMoney(p.amount)}</span>
        </div>
        <div className="text-xs text-muted">{p.shop_id}</div>
        {p.payment_mode === "hold_capture" && (
          <div data-testid="paid-from-hold">
            <Badge tone="green">{t("o_paid_from_hold")}</Badge>
          </div>
        )}
        {p.payment_mode === "hold_wait" && p.status === "authorized" && (
          <div className="flex flex-wrap items-center gap-2" data-testid="waiting-hold">
            <Badge tone="amber">{t("o_waiting_hold")}</Badge>
            <Button
              variant="ghost"
              data-testid="pay-manually"
              onClick={() =>
                api.retryPayment(p.purchase_id).then(() => onChange?.()).catch((e) => setError(e instanceof ApiError ? e.title : t("error_generic")))
              }
            >
              {t("o_pay_manually")}
            </Button>
          </div>
        )}
        {(p.payment_mode === "hold_capture" || p.payment_mode === "hold_wait") && (
          <HoldStep intentId={p.intent_mandate_id} compact />
        )}
        {p.reasons && p.reasons.length > 0 && (
          <ul className="space-y-1 text-sm">
            {p.reasons.map((r) => <li key={r.rule_id}>{r.message_ka}</li>)}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-2">
          {canPay && !urlOk && (
            <span data-testid="pay-disabled" aria-disabled="true" className="cursor-not-allowed rounded-xl bg-black/15 px-4 py-2 text-sm font-semibold text-muted">
              {t("o_pay")}
            </span>
          )}
          {canPay && urlOk && (
            <a
              href={p.checkout_url!}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="pay-link"
              className="rounded-xl bg-brand px-4 py-2 text-sm font-semibold text-white hover:brightness-110"
            >
              {t("o_pay")}
            </a>
          )}
          {p.status === "payment_failed" && (
            <Button
              variant="ghost"
              onClick={() =>
                api.retryPayment(p.purchase_id).then(() => onChange?.()).catch((e) => setError(e instanceof ApiError ? e.title : t("error_generic")))
              }
            >
              {t("o_retry")}
            </Button>
          )}
        </div>
        {canPay && (
          <p className="text-xs text-muted">
            {t("o_card_hint")}: <span className="num font-mono">{FLITT_OK}</span> ({t("o_card_ok")}),{" "}
            <span className="num font-mono">{FLITT_DECLINE}</span> ({t("o_card_decline")})
          </p>
        )}
        <ErrorNote message={error} />
        <details>
          <summary className="cursor-pointer text-sm font-semibold">{t("true_cost")}</summary>
          <div className="mt-2"><TrueCostCard tc={p.true_cost} /></div>
        </details>
        {p.order_id && <OrderAftercare purchase={p} />}
      </div>
    </Card>
  );
}
