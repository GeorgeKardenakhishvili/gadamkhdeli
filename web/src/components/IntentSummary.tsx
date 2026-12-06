"use client";
import type { IntentDraft, IntentMandate } from "@/types/contracts";
import { formatMoney } from "@/lib/money";
import { useLang } from "./LangProvider";

export function IntentSummary({ d }: { d: IntentDraft | IntentMandate }) {
  const { t } = useLang();
  const watch = d.mode === "watch";
  const items: Array<[string, string]> = [
    [t("m_budget"), formatMoney(d.budget_max)],
    [t("m_categories"), d.categories.join(", ")],
    [t("m_months"), d.allow_installments === false ? "—" : String(d.max_installment_months ?? 0)],
    [t("m_mode"), watch ? t("m_mode_watch") : t("m_mode_buy_now")],
    [t("m_expiry"), new Date(d.intent_expiry).toLocaleString()],
  ];
  if (d.merchants?.length) items.push([t("m_merchants"), d.merchants.join(", ")]);
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm sm:grid-cols-3">
      <div className="col-span-full text-sm">{d.natural_language_description}</div>
      {items.map(([k, v]) => (
        <div key={k}>
          <dt className="text-xs text-muted">{k}</dt>
          <dd className="num font-semibold">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
