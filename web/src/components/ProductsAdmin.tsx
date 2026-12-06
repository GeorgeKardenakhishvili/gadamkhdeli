"use client";
import { useState } from "react";
import { api, ApiError, type AdminProduct } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { formatGel, parseGelToMinor } from "@/lib/money";
import { stockState, stockTone } from "@/lib/status";
import { useLang } from "./LangProvider";
import { Badge, Button, Card, ErrorNote, MockBadge, PageTitle, inputCls } from "./ui";

type Draft = { price?: string; stock?: string };
const STOCK_RE = /^\d{1,6}$/;
const MAX_STOCK = 100_000; // merchant StockBody le=100000
const stockValid = (s: string) => STOCK_RE.test(s) && Number(s) <= MAX_STOCK;

/** Shop staff view of every seeded shop's catalog: see and change price and stock (MOCK). */
export function ProductsAdmin() {
  const { t } = useLang();
  const { data, error: loadError, reload } = usePoll(() => api.adminProducts(), 5000);
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [saved, setSaved] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const key = (shop: string, sku: string) => `${shop}/${sku}`;
  const edit = (k: string, d: Draft) => setDrafts((all) => ({ ...all, [k]: { ...all[k], ...d } }));

  async function act(k: string | null, action: string, body: Record<string, unknown>) {
    setError(null);
    try {
      await api.adminDemo(action, body);
      if (k) {
        setDrafts(({ [k]: _done, ...rest }) => rest);
        setSaved(k);
      }
      await reload();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    }
  }

  async function save(shop: string, p: AdminProduct) {
    const k = key(shop, p.sku);
    const d = drafts[k] ?? {};
    setError(null);
    try {
      if (d.price !== undefined) {
        const minor = parseGelToMinor(d.price);
        if (minor !== null && minor !== p.price_minor) await api.adminDemo("price", { shop, sku: p.sku, amount_minor: minor });
      }
      if (d.stock !== undefined && stockValid(d.stock) && Number(d.stock) !== p.stock) {
        await api.adminDemo("stock", { shop, sku: p.sku, stock: Number(d.stock) });
      }
      setDrafts(({ [k]: _done, ...rest }) => rest);
      setSaved(k);
      await reload();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    }
  }

  return (
    <>
      <PageTitle aside={<MockBadge />}>{t("prod_title")}</PageTitle>
      <p className="mb-4 text-sm text-muted">{t("prod_note")}</p>
      <div className="mb-4 space-y-2">
        <ErrorNote message={error ?? loadError} />
      </div>
      <div className="space-y-5">
        {(data ?? []).map((shop) => (
          <Card key={shop.shop}>
            <div className="mb-3 flex items-center justify-between gap-3">
              <h2 className="text-lg font-semibold" data-testid={`shop-${shop.shop}`}>
                {shop.shop}
              </h2>
              <Button variant="ghost" data-testid={`reset-${shop.shop}`} disabled={!!shop.error} onClick={() => act(null, "reset", { shop: shop.shop })}>
                {t("prod_reset")}
              </Button>
            </div>
            {shop.error ? (
              <p className="text-sm text-danger">
                {t("prod_shop_down")} ({shop.error})
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[820px] text-sm">
                  <thead className="text-left text-xs uppercase tracking-wide text-muted">
                    <tr>
                      <th className="py-2 pr-3">{t("prod_name")}</th>
                      <th className="py-2 pr-3">{t("prod_price")}</th>
                      <th className="py-2 pr-3">{t("prod_stock")}</th>
                      <th className="py-2 pr-3">{t("prod_sold")}</th>
                      <th className="py-2 pr-3" />
                    </tr>
                  </thead>
                  <tbody>
                    {shop.products.map((p) => {
                      const k = key(shop.shop, p.sku);
                      const d = drafts[k] ?? {};
                      const st = stockState(p);
                      const priceOk = d.price === undefined || parseGelToMinor(d.price) !== null;
                      const stockOk = d.stock === undefined || stockValid(d.stock);
                      const dirty = d.price !== undefined || d.stock !== undefined;
                      return (
                        <tr key={p.sku} className="border-t border-line align-top" data-testid={`row-${p.sku}`}>
                          <td className="py-2 pr-3">
                            <div className="font-medium">{p.title_ka}</div>
                            <div className="font-mono text-xs text-muted">
                              {p.sku} · {p.category}
                              {p.delivery_minor > 0 ? ` · ${t("prod_delivery")} ${formatGel(p.delivery_minor)}` : ""}
                            </div>
                            {Object.keys(p.specs).length > 0 && (
                              <div className="text-xs text-muted">
                                {Object.entries(p.specs)
                                  .map(([sk, sv]) => `${sk}: ${sv}`)
                                  .join(" · ")}
                              </div>
                            )}
                            {p.attack && (
                              <div className="mt-1">
                                <Badge tone="red" title={t("prod_attack")}>
                                  {t("prod_attack")}: {p.attack}
                                </Badge>
                              </div>
                            )}
                          </td>
                          <td className="w-40 py-2 pr-3">
                            <input
                              className={`${inputCls} ${priceOk ? "" : "border-danger"}`}
                              aria-label={`${t("prod_price")} ${p.sku}`}
                              inputMode="decimal"
                              value={d.price ?? (p.price_minor / 100).toFixed(2)}
                              onChange={(e) => edit(k, { price: e.target.value })}
                            />
                            {p.price_minor !== p.base_price_minor && (
                              <div className="mt-1 text-xs text-muted">
                                {t("prod_base")}: <span className="line-through">{formatGel(p.base_price_minor)}</span>
                              </div>
                            )}
                          </td>
                          <td className="w-36 py-2 pr-3">
                            <input
                              className={`${inputCls} ${stockOk ? "" : "border-danger"}`}
                              aria-label={`${t("prod_stock")} ${p.sku}`}
                              inputMode="numeric"
                              value={d.stock ?? String(p.stock)}
                              onChange={(e) => edit(k, { stock: e.target.value })}
                            />
                            <div className="mt-1">
                              <Badge tone={stockTone(st)}>{t(`prod_state_${st}`)}</Badge>
                            </div>
                          </td>
                          <td className="py-2 pr-3 tabular-nums text-muted">{p.sold}</td>
                          <td className="space-y-1 py-2 text-right">
                            <Button data-testid={`save-${p.sku}`} disabled={!dirty || !priceOk || !stockOk} onClick={() => save(shop.shop, p)}>
                              {saved === k && !dirty ? `✓ ${t("prod_saved")}` : t("prod_save")}
                            </Button>
                            <div>
                              {st === "out" ? (
                                <Button
                                  variant="ghost"
                                  data-testid={`restock-${p.sku}`}
                                  onClick={() => act(k, "stock", { shop: shop.shop, sku: p.sku, stock: Math.max(p.seed_stock, 1) })}
                                >
                                  {t("prod_restock")}
                                </Button>
                              ) : (
                                <Button variant="danger" data-testid={`oos-${p.sku}`} onClick={() => act(k, "out-of-stock", { shop: shop.shop, sku: p.sku, out_of_stock: true })}>
                                  {t("prod_oos")}
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        ))}
      </div>
    </>
  );
}
