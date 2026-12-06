"use client";
import type { TrueCostBreakdown } from "@/types/contracts";
import { formatMoney } from "@/lib/money";
import { useLang } from "./LangProvider";
import { Card } from "./ui";

function Row({ label, value, strong, tone }: { label: string; value: string; strong?: boolean; tone?: string }) {
  return (
    <div className={`flex justify-between gap-3 py-1 text-sm ${strong ? "border-t border-line pt-2 font-bold" : ""} ${tone ?? ""}`}>
      <span className={strong ? "" : "text-muted"}>{label}</span>
      <span className="num">{value}</span>
    </div>
  );
}

export function TrueCostCard({ tc, title, note }: { tc: TrueCostBreakdown; title?: string; note?: string }) {
  const { t } = useLang();
  const f = tc.financing;
  return (
    <Card className="!p-4" >
      <div data-testid="true-cost-card">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="font-semibold">{title ?? t("true_cost")}</h3>
          <span className="num text-lg font-extrabold text-brand" data-testid="true-cost-total">
            {formatMoney(tc.true_cost)}
          </span>
        </div>
        <Row label={`${t("tc_unit")} × ${tc.quantity}`} value={formatMoney(tc.items_total)} />
        {tc.addons.map((a) => (
          <Row key={a.addon_id} label={a.title_ka + (a.mandatory ? " *" : "")} value={formatMoney(a.amount)} />
        ))}
        <Row label={t("tc_delivery")} value={formatMoney(tc.delivery)} />
        <Row label={t("tc_fee")} value={formatMoney(tc.flitt_charge)} />
        <Row label={t("tc_financing")} value={formatMoney(tc.financing_cost)} />
        <Row label={t("tc_total")} value={formatMoney(tc.true_cost)} strong />
        {f && (
          <div className="mt-3 grid grid-cols-2 gap-3 rounded-xl bg-paper p-3 text-xs" data-testid="installment-breakdown">
            <div>
              <div className="mb-1 font-semibold text-brand">{t("tc_cash")}</div>
              <div className="num text-base font-bold">{formatMoney(tc.cash_part)}</div>
            </div>
            <div>
              <div className="mb-1 font-semibold text-info">
                {t("tc_plan")} · {f.months} {t("tc_months")}
              </div>
              <div className="num text-base font-bold">{formatMoney(f.total)}</div>
              <div className="num text-muted">
                {t("tc_down")}: {formatMoney(f.down_payment)}
              </div>
              <div className="num text-muted">
                {t("tc_interest")}: {formatMoney(f.interest)}
              </div>
              <div className="num text-muted">
                {t("tc_upfront")}: {formatMoney(f.upfront_fee)}
              </div>
              <div className="num text-muted">
                {t("tc_monthly_fee")}: {formatMoney(f.monthly_fee_total)}
              </div>
            </div>
          </div>
        )}
        {note && <p className="mt-2 text-xs text-muted">{note}</p>}
      </div>
    </Card>
  );
}
