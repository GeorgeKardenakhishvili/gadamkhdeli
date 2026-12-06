"use client";
import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { parseGelToMinor } from "@/lib/money";
import { useLang } from "./LangProvider";
import { Button, Card, ErrorNote, MockBadge, PageTitle, inputCls } from "./ui";

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Card>
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">{title}</h2>
          <MockBadge />
        </div>
        {children}
      </div>
    </Card>
  );
}

export function AdminDemo() {
  const { t } = useLang();
  const { data: shops } = usePoll(() => api.adminShops(), 60000, () => true);
  const { data: purchases } = usePoll(() => api.purchases(), 5000);
  const [shop, setShop] = useState("");
  const [sku, setSku] = useState("");
  const [price, setPrice] = useState("");
  const [orderId, setOrderId] = useState("");
  const [status, setStatus] = useState<"shipped" | "delivered">("shipped");
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const orders = (purchases ?? []).filter((p) => p.order_id);
  const curOrder = orders.find((p) => p.order_id === orderId) ?? orders[0];
  const effShop = shop || shops?.[0] || "";
  // for order-based hooks the shop must be the order's shop_id
  const orderShop = curOrder?.shop_id ?? effShop;

  async function run(key: string, action: string, body: Record<string, unknown>) {
    setError(null);
    try {
      await api.adminDemo(action, body);
      setDone(key);
    } catch (e) {
      setDone(null);
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    }
  }
  const mark = (k: string) => (done === k ? `✓ ${t("admin_done")}` : t("admin_apply"));
  const minor = parseGelToMinor(price);

  return (
    <>
      <PageTitle aside={<MockBadge />}>{t("admin_title")}</PageTitle>
      <p className="mb-4 text-sm text-muted">{t("admin_note")}</p>
      <div className="grid gap-4 md:grid-cols-2">
        <Panel title={t("admin_price_drop")}>
          <select className={inputCls} aria-label={t("admin_shop")} value={effShop} onChange={(e) => setShop(e.target.value)}>
            {(shops ?? []).map((s) => <option key={s}>{s}</option>)}
          </select>
          <input className={inputCls} placeholder={t("admin_sku")} value={sku} onChange={(e) => setSku(e.target.value)} />
          <input className={inputCls} placeholder={t("admin_price")} inputMode="decimal" value={price} onChange={(e) => setPrice(e.target.value)} />
          <Button data-testid="demo-price" disabled={!sku || minor === null} onClick={() => run("price", "price", { shop: effShop, sku, amount_minor: minor })}>
            {mark("price")}
          </Button>
        </Panel>

        <Panel title={t("admin_delivery")}>
          <select className={inputCls} aria-label={t("admin_order")} value={curOrder?.order_id ?? ""} onChange={(e) => setOrderId(e.target.value)}>
            {orders.map((p) => <option key={p.order_id!} value={p.order_id!}>{p.order_id} · {p.shop_id}</option>)}
          </select>
          <select className={inputCls} aria-label={t("admin_status")} value={status} onChange={(e) => setStatus(e.target.value as "shipped" | "delivered")}>
            <option value="shipped">shipped</option>
            <option value="delivered">delivered</option>
          </select>
          <Button data-testid="demo-delivery" disabled={!curOrder} onClick={() => run("delivery", "delivery", { shop: orderShop, order_id: curOrder?.order_id, status })}>
            {mark("delivery")}
          </Button>
        </Panel>

        <Panel title={t("admin_damaged")}>
          <p className="text-xs text-muted">{curOrder ? `${curOrder.order_id} · ${orderShop}` : t("orders_empty")}</p>
          <Button variant="danger" data-testid="demo-damage" disabled={!curOrder} onClick={() => run("damage", "damage", { shop: orderShop, order_id: curOrder?.order_id, damaged: true })}>
            {mark("damage")}
          </Button>
        </Panel>

        <Panel title={t("admin_oos")}>
          <select className={inputCls} aria-label={t("admin_shop")} value={effShop} onChange={(e) => setShop(e.target.value)}>
            {(shops ?? []).map((s) => <option key={s}>{s}</option>)}
          </select>
          <input className={inputCls} placeholder={t("admin_sku")} value={sku} onChange={(e) => setSku(e.target.value)} />
          <Button variant="danger" data-testid="demo-oos" disabled={!sku} onClick={() => run("oos", "out-of-stock", { shop: effShop, sku, out_of_stock: true })}>
            {mark("oos")}
          </Button>
        </Panel>

        <Panel title={t("admin_tick")}>
          <Button data-testid="demo-tick" onClick={() => run("tick", "watch-tick", {})}>{mark("tick")}</Button>
        </Panel>
      </div>
      <div className="mt-4"><ErrorNote message={error} /></div>
    </>
  );
}
