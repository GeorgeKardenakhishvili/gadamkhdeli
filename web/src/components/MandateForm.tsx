"use client";
import { useState } from "react";
import type { IntentDraft } from "@/types/contracts";
import { api, ApiError } from "@/lib/api";
import { parseGelToMinor } from "@/lib/money";
import { useLang } from "./LangProvider";
import { Button, Card, ErrorNote, inputCls } from "./ui";

export function buildDraft(f: {
  description: string;
  budget: string;
  categories: string;
  merchants: string;
  expiryDays: number;
  months: number;
  installments: boolean;
  mode: "buy_now" | "watch";
  confirm: boolean;
  refundable: boolean;
}, now: number = Date.now()): IntentDraft | null {
  const minor = parseGelToMinor(f.budget);
  const cats = f.categories.split(",").map((s) => s.trim()).filter(Boolean);
  if (!minor || cats.length === 0 || !f.description.trim()) return null;
  const expiry = new Date(now + f.expiryDays * 86400_000).toISOString();
  return {
    natural_language_description: f.description.trim(),
    budget_max: { amount_minor: minor, currency: "GEL" },
    categories: cats as [string, ...string[]],
    merchants: f.merchants.split(",").map((s) => s.trim()).filter(Boolean),
    intent_expiry: expiry,
    allow_installments: f.installments,
    max_installment_months: f.installments ? f.months : 0,
    mode: f.mode,
    user_cart_confirmation_required: f.confirm,
    requires_refundability: f.refundable,
    watch: f.mode === "watch" ? { check_interval_s: 60, watch_until: expiry } : null,
  };
}

function L({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1 text-xs font-medium text-muted">
      <span>{label}</span>
      {children}
    </label>
  );
}

export function MandateForm({ onCreated }: { onCreated: () => void }) {
  const { t } = useLang();
  const [f, setF] = useState({
    description: "",
    budget: "2500",
    categories: "laptops",
    merchants: "",
    expiryDays: 7,
    months: 12,
    installments: true,
    mode: "buy_now" as "buy_now" | "watch",
    confirm: false,
    refundable: false,
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((p) => ({ ...p, [k]: v }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const draft = buildDraft(f);
    if (!draft) return setError(t("error_generic"));
    setBusy(true);
    setError(null);
    try {
      await api.createIntent(draft);
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError ? `${err.title}${err.detail ? `: ${err.detail}` : ""}` : t("error_generic"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <h2 className="mb-3 text-lg font-bold">{t("mandate_new")}</h2>
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2" data-testid="mandate-form">
        <div className="sm:col-span-2">
          <L label={t("m_description")}>
            <input className={inputCls} value={f.description} onChange={(e) => set("description", e.target.value)} />
          </L>
        </div>
        <L label={t("m_budget")}>
          <input className={inputCls} inputMode="decimal" value={f.budget} onChange={(e) => set("budget", e.target.value)} />
        </L>
        <L label={t("m_categories")}>
          <input className={inputCls} value={f.categories} onChange={(e) => set("categories", e.target.value)} />
        </L>
        <L label={t("m_merchants")}>
          <input className={inputCls} value={f.merchants} onChange={(e) => set("merchants", e.target.value)} />
        </L>
        <L label={`${t("m_expiry")} (days)`}>
          <input className={inputCls} type="number" min={1} value={f.expiryDays} onChange={(e) => set("expiryDays", Number(e.target.value))} />
        </L>
        <L label={t("m_mode")}>
          <select className={inputCls} value={f.mode} onChange={(e) => set("mode", e.target.value as "buy_now" | "watch")}>
            <option value="buy_now">{t("m_mode_buy_now")}</option>
            <option value="watch">{t("m_mode_watch")}</option>
          </select>
        </L>
        <L label={t("m_months")}>
          <input className={inputCls} type="number" min={0} max={36} value={f.months} disabled={!f.installments} onChange={(e) => set("months", Number(e.target.value))} />
        </L>
        <div className="space-y-1 text-sm sm:col-span-2">
          <div className="text-xs font-medium text-muted">{t("m_autonomy")}</div>
          <label className="flex items-center gap-2"><input type="checkbox" checked={f.installments} onChange={(e) => set("installments", e.target.checked)} />{t("m_installments")}</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={f.confirm} onChange={(e) => set("confirm", e.target.checked)} />{t("m_confirm")}</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={f.refundable} onChange={(e) => set("refundable", e.target.checked)} />{t("m_refundable")}</label>
        </div>
        <div className="sm:col-span-2"><ErrorNote message={error} /></div>
        <div className="sm:col-span-2">
          <Button type="submit" disabled={busy}>{t("m_create")}</Button>
        </div>
      </form>
    </Card>
  );
}
