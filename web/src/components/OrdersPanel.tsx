"use client";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { useLang } from "./LangProvider";
import { OrderCard } from "./OrderCard";
import { Button, ErrorNote, PageTitle } from "./ui";

export function OrdersPanel() {
  const { t } = useLang();
  const { data, reload, error, loading } = usePoll(() => api.purchases(), 3000);
  return (
    <>
      <PageTitle aside={<Button variant="ghost" onClick={() => void reload()}>{t("o_refresh")}</Button>}>
        {t("orders_title")}
      </PageTitle>
      <ErrorNote message={error} />
      {loading && <p className="text-sm text-muted">{t("loading")}</p>}
      {data && data.length === 0 && <p className="text-sm text-muted">{t("orders_empty")}</p>}
      <div className="grid gap-5 lg:grid-cols-2">
        {data?.map((p) => <OrderCard key={p.purchase_id} initial={p} onChange={reload} />)}
      </div>
    </>
  );
}
