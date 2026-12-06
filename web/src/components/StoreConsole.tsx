"use client";
import Link from "next/link";
import { useState } from "react";
import type { Claim } from "@/types/contracts";
import { api, ApiError, type StoreClaimView } from "@/lib/api";
import { damageTypeKey, isClaimSettled, storeClaimTone, storePhotoUrl } from "@/lib/claims";
import { usePoll } from "@/lib/hooks";
import { formatMoney } from "@/lib/money";
import { claimStatusKey, claimTone } from "@/lib/status";
import type { Key } from "@/lib/i18n";
import { AssessmentCard, ClaimTimeline, RoutingReasons, ScreeningPanel } from "./ClaimBits";
import { useLang } from "./LangProvider";
import { Badge, Button, Card, ErrorNote, MockBadge, PageTitle, inputCls } from "./ui";

type Row = StoreClaimView & { shop: string };
const rowKey = (r: Pick<Row, "shop" | "store_claim_id">) => `${r.shop}/${r.store_claim_id}`;
const STORE_STATUS_KEY: Record<string, Key> = {
  received: "st_status_received",
  accepted: "st_status_accepted",
  disputed: "st_status_disputed",
};
const REASON_MIN = 3;
const REASON_MAX = 1000;

const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "—");

function Hash({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-muted">—</span>;
  return (
    <span className="break-all font-mono text-[11px]" title={value}>
      {value.length > 24 ? `${value.slice(0, 12)}…${value.slice(-8)}` : value}
    </span>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  );
}

/** Follow the customer's postpurchase claim after a decision until it settles (refunded / disputed). */
function CustomerClaimFollow({ claimId }: { claimId: string }) {
  const { t } = useLang();
  const { data, error, reload } = usePoll<Claim>(
    async () => {
      const c = await api.claim(claimId);
      if (isClaimSettled(c.status)) return c;
      await api.claimsTick().catch(() => undefined); // don't wait for the 5 s background poll
      return api.claim(claimId);
    },
    2500,
    (c) => isClaimSettled(c.status),
  );
  const key = data ? claimStatusKey(data.status) : null;
  return (
    <div className="space-y-2 rounded-xl border border-line bg-paper p-3 text-sm" data-testid="customer-claim">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <b>{t("st_follow")}</b>
        <div className="flex items-center gap-2">
          {data ? <Badge tone={claimTone(data.status)}>{key ? t(key) : data.status}</Badge> : <span className="text-xs text-muted">{t("st_follow_wait")}</span>}
          <Button variant="ghost" className="!px-2 !py-1 text-xs" onClick={() => void api.claimsTick().catch(() => undefined).then(reload)}>
            {t("st_refresh_now")}
          </Button>
        </div>
      </div>
      {data && <ClaimTimeline claim={data} />}
      <ErrorNote message={error} />
    </div>
  );
}

function AcceptDialog({ row, onCancel, onConfirm, busy }: { row: Row; onCancel: () => void; onConfirm: () => void; busy: boolean }) {
  const { t } = useLang();
  const amount = row.packet?.claimed_amount ?? { amount_minor: row.paid_unit_price.amount_minor * row.qty, currency: "GEL" as const };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4" role="dialog" aria-modal="true" aria-labelledby="accept-title">
      <div className="w-full max-w-md rounded-2xl border border-line bg-card p-5 shadow-xl">
        <h2 id="accept-title" className="mb-2 text-lg font-bold">
          {t("st_accept_confirm")}
        </h2>
        <p className="mb-4 text-sm">
          {t("st_accept_confirm_body")}: <b className="num">{formatMoney(amount)}</b>
          <span className="block text-xs text-muted">
            {row.packet?.product.title_ka ?? row.sku} · {row.order_id}
          </span>
        </p>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onCancel} disabled={busy}>
            {t("cancel")}
          </Button>
          <Button onClick={onConfirm} disabled={busy} data-testid="accept-confirm" autoFocus>
            {t("st_confirm")}
          </Button>
        </div>
      </div>
    </div>
  );
}

function Decision({ row, onDecided }: { row: Row; onDecided: () => void }) {
  const { t } = useLang();
  const [confirming, setConfirming] = useState(false);
  const [disputing, setDisputing] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reasonLen = reason.trim().length;
  const reasonOk = reasonLen >= REASON_MIN && reasonLen <= REASON_MAX;

  async function decide(action: "accept" | "dispute") {
    setBusy(true);
    setError(null);
    try {
      await api.storeDecide(row.shop, row.store_claim_id, action, action === "dispute" ? { reason_ka: reason.trim() } : {});
      setConfirming(false);
      setDisputing(false);
      onDecided();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.title}${e.detail ? `: ${e.detail}` : ""}` : t("error_generic"));
    } finally {
      setBusy(false);
    }
  }

  if (row.status !== "received") {
    return (
      <div className="space-y-3">
        <div className={`rounded-xl border p-3 text-sm ${row.status === "accepted" ? "border-brand/30 bg-brand-soft/50" : "border-danger/30 bg-danger-soft/50"}`} data-testid="store-decision">
          <div className="flex flex-wrap items-center gap-2">
            <b>{t("st_decided")}:</b>
            <Badge tone={storeClaimTone(row.status)}>{t(STORE_STATUS_KEY[row.status] ?? "st_status_received")}</Badge>
            <span className="text-xs text-muted">{fmtTime(row.decided_at)}</span>
          </div>
          {row.status === "disputed" && row.reason_ka && (
            <p className="mt-2">
              <span className="text-xs text-muted">{t("st_store_reason")}: </span>
              {row.reason_ka}
            </p>
          )}
        </div>
        <CustomerClaimFollow claimId={row.claim_id} />
      </div>
    );
  }

  return (
    <div className="space-y-3" data-testid="store-actions">
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => setConfirming(true)} disabled={busy} data-testid="store-accept">
          ✓ {t("st_accept")}
        </Button>
        <Button variant="danger" onClick={() => setDisputing((d) => !d)} disabled={busy} data-testid="store-dispute">
          ✗ {t("st_dispute")}
        </Button>
      </div>
      {disputing && (
        <div className="space-y-2 rounded-xl border border-danger/25 bg-danger-soft/30 p-3">
          <label className="block text-sm font-semibold" htmlFor="dispute-reason">
            {t("st_dispute_reason")}
          </label>
          <textarea
            id="dispute-reason"
            className={inputCls}
            rows={3}
            maxLength={REASON_MAX}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={t("st_dispute_placeholder")}
          />
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
            <span>{t("st_dispute_hint")}</span>
            <span className="num">
              {reasonLen}/{REASON_MAX}
            </span>
          </div>
          <Button variant="danger" disabled={!reasonOk || busy} onClick={() => decide("dispute")} data-testid="dispute-send">
            {t("st_dispute_send")}
          </Button>
        </div>
      )}
      <ErrorNote message={error} />
      {confirming && <AcceptDialog row={row} busy={busy} onCancel={() => setConfirming(false)} onConfirm={() => decide("accept")} />}
    </div>
  );
}

function ClaimDetail({ row, onDecided }: { row: Row; onDecided: () => void }) {
  const { t } = useLang();
  const pk = row.packet;
  const product = pk?.product;
  const a = pk?.assessment;
  const photo = storePhotoUrl(row.shop, row.store_claim_id);
  const purchase = pk?.purchase;
  const events = pk?.delivery_events ?? row.delivery_events ?? [];
  return (
    <Card className="space-y-4" >
      <div className="flex flex-wrap items-start justify-between gap-3" data-testid="store-claim-detail">
        <div>
          <h2 className="text-lg font-bold">{product?.title_ka ?? row.sku}</h2>
          <div className="font-mono text-xs text-muted">
            {row.shop} · {row.order_id} · {row.store_claim_id}
          </div>
        </div>
        <div className="flex flex-col items-end gap-1">
          <Badge tone={storeClaimTone(row.status)}>{t(STORE_STATUS_KEY[row.status] ?? "st_status_received")}</Badge>
          <span className="text-xs text-muted">{t("st_claimed_amount")}</span>
          <span className="num text-xl font-extrabold">{formatMoney(pk?.claimed_amount)}</span>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <div className="text-sm font-semibold">{t("st_photo")}</div>
          {photo ? (
            // eslint-disable-next-line @next/next/no-img-element -- proxied, auth'd bytes; next/image would re-fetch without our route
            <img src={photo} alt={t("st_photo")} className="max-h-80 w-full rounded-xl border border-line bg-paper object-contain" data-testid="claim-photo" />
          ) : null}
          <div className="text-xs text-muted">
            {t("st_photo_hash")}: <Hash value={row.photo_sha256} />
          </div>
          {row.note_ka && (
            <div className="rounded-lg border border-line p-2 text-sm">
              <div className="flex items-center gap-2 text-xs text-muted">
                {t("st_customer_note")}
                {row.note_flagged && <Badge tone="red">⚠ {t("st_note_flagged")}</Badge>}
              </div>
              <div className="break-words">{row.note_ka}</div>
            </div>
          )}
        </div>
        <div className="space-y-2">
          <div className="text-sm font-semibold">{t("st_compare")}</div>
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted">
              <tr>
                <th className="pb-1 pr-2" />
                <th className="pb-1 pr-2">{t("st_product")}</th>
                <th className="pb-1">{t("st_photo_shows")}</th>
              </tr>
            </thead>
            <tbody className="align-top">
              <tr className="border-t border-line">
                <td className="py-1.5 pr-2 text-xs text-muted">{t("prod_name")}</td>
                <td className="py-1.5 pr-2">
                  {product?.title_ka ?? row.sku}
                  <div className="text-xs text-muted">{[product?.brand, product?.colour, product?.category].filter(Boolean).join(" · ")}</div>
                </td>
                <td className="py-1.5">
                  {a && a.status === "ok" ? (
                    <Badge tone={a.matches_order ? "green" : "red"}>
                      {t("st_matches_order")}: {a.matches_order ? t("c_yes") : t("c_no")} · {a.match_confidence ?? "—"}%
                    </Badge>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
              </tr>
              <tr className="border-t border-line">
                <td className="py-1.5 pr-2 text-xs text-muted">{t("st_damage")}</td>
                <td className="py-1.5 pr-2 text-muted">—</td>
                <td className="py-1.5">{a && a.status === "ok" ? `${t(damageTypeKey(a.damage_type))} · ${a.damage_confidence ?? "—"}%` : "—"}</td>
              </tr>
              <tr className="border-t border-line">
                <td className="py-1.5 pr-2 text-xs text-muted">{t("st_text_in_image")}</td>
                <td className="py-1.5 pr-2 text-muted">—</td>
                <td className="break-words py-1.5 font-mono text-xs">{a?.text_in_image || "—"}</td>
              </tr>
              <tr className="border-t border-line">
                <td className="py-1.5 pr-2 text-xs text-muted">SKU · {t("st_qty")}</td>
                <td className="py-1.5 pr-2 font-mono text-xs">
                  {row.sku} · ×{row.qty} · {formatMoney(row.paid_unit_price)}
                </td>
                <td />
              </tr>
            </tbody>
          </table>
          {product?.specs && Object.keys(product.specs).length > 0 && (
            <div className="text-xs text-muted">
              {Object.entries(product.specs)
                .map(([k, v]) => `${k}: ${v}`)
                .join(" · ")}
            </div>
          )}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <AssessmentCard a={a} />
        <div className="space-y-4">
          <ScreeningPanel s={pk?.screening} />
          <RoutingReasons hits={pk?.routing_reasons} />
        </div>
      </div>

      <Decision row={row} onDecided={onDecided} />

      <details className="rounded-xl border border-line p-3 text-sm" data-testid="evidence-packet">
        <summary className="cursor-pointer font-semibold">
          {t("st_packet")} <span className="font-mono text-[10px] text-muted">v{pk?.packet_version ?? "1"} · {fmtTime(pk?.built_at)}</span>
        </summary>
        <div className="mt-3 grid gap-4 md:grid-cols-2">
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <Field label={t("st_purchase")}>
              <Hash value={purchase?.purchase_id} /> {purchase && <Badge tone="gray">{purchase.purchase_status}</Badge>}
            </Field>
            <Field label={t("st_intent")}>
              <Hash value={purchase?.intent_mandate_id} />
            </Field>
            <Field label={t("st_cart")}>
              <Hash value={purchase?.cart_mandate_id} />
              <div>
                <Hash value={purchase?.cart_mandate_hash} />
              </div>
            </Field>
            <Field label={t("st_payment_mandate")}>
              <Hash value={purchase?.payment_mandate_id} />
              <div>
                <Hash value={purchase?.payment_mandate_hash} />
              </div>
            </Field>
            <Field label={t("st_payment")}>
              {purchase?.payment_status ?? "—"} · {purchase?.payment_provider ?? "—"}
            </Field>
            <Field label={t("st_captured")}>
              <span className="num">{formatMoney(purchase?.captured)}</span>
            </Field>
            <Field label={t("st_refunded")}>
              <span className="num">{formatMoney(purchase?.refunded)}</span>
            </Field>
            <Field label={t("st_photo_hash")}>
              <Hash value={pk?.photo_sha256 ?? row.photo_sha256} />
            </Field>
          </dl>
          <div className="space-y-3">
            <div>
              <div className="mb-1 text-xs font-semibold">{t("st_delivery")}</div>
              <ol className="space-y-1 border-l-2 border-line pl-3 text-xs">
                {events.map((e, i) => (
                  <li key={i}>
                    <b>{e.status}</b> <span className="text-muted">· {fmtTime(e.at)}</span>
                  </li>
                ))}
                {events.length === 0 && <li className="text-muted">—</li>}
              </ol>
            </div>
            <div>
              <div className="mb-1 flex items-center justify-between text-xs font-semibold">
                {t("st_audit_refs")}
                <Link href="/audit" className="font-normal text-info underline">
                  {t("st_open_audit")} →
                </Link>
              </div>
              <ul className="space-y-1 text-xs">
                {(pk?.audit_refs ?? []).map((r) => (
                  <li key={`${r.seq}-${r.hash}`} className="flex flex-wrap items-center gap-2">
                    <Link href="/audit" className="num font-mono text-info" title="seq">
                      #{r.seq}
                    </Link>
                    <Badge tone="blue">{r.type}</Badge>
                    <Hash value={r.hash} />
                  </li>
                ))}
                {(pk?.audit_refs ?? []).length === 0 && <li className="text-muted">—</li>}
              </ul>
            </div>
          </div>
        </div>
      </details>
    </Card>
  );
}

/** Shop-owner console (MOCK): claim inbox, evidence, accept / dispute (D11). */
export function StoreConsole() {
  const { t } = useLang();
  const { data, error, reload } = usePoll(() => api.storeClaims(), 4000);
  const [shop, setShop] = useState<string>("all");
  const [selected, setSelected] = useState<string | null>(null);

  const shops = data ?? [];
  const rows: Row[] = shops
    .flatMap((s) => s.claims.map((c) => ({ ...c, shop: s.shop })))
    .filter((r) => shop === "all" || r.shop === shop)
    .sort((a, b) => b.received_at.localeCompare(a.received_at));
  const current = rows.find((r) => rowKey(r) === selected) ?? rows[0] ?? null;
  const pending = (id: string) => shops.find((s) => s.shop === id)?.claims.filter((c) => c.status === "received").length ?? 0;
  const tabs = ["all", ...shops.map((s) => s.shop)];

  return (
    <>
      <PageTitle
        aside={
          <div className="flex items-center gap-2">
            <Button variant="ghost" onClick={() => void api.claimsTick().catch(() => undefined).then(reload)}>
              {t("st_refresh_now")}
            </Button>
            <MockBadge label="MOCK STORE" />
          </div>
        }
      >
        {t("st_title")}
      </PageTitle>
      <p className="mb-4 text-sm text-muted">{t("st_note")}</p>
      <div className="mb-4 flex flex-wrap gap-1" role="tablist">
        {tabs.map((id) => {
          const n = id === "all" ? shops.reduce((acc, s) => acc + pending(s.shop), 0) : pending(id);
          const down = shops.find((s) => s.shop === id)?.error;
          return (
            <button
              key={id}
              role="tab"
              aria-selected={shop === id}
              data-testid={`store-tab-${id}`}
              onClick={() => setShop(id)}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition ${shop === id ? "bg-ink text-white" : "border border-line bg-white text-ink/70 hover:bg-black/5"}`}
            >
              {id === "all" ? t("st_all_shops") : id}
              {n > 0 && <span className="ml-1.5 rounded-full bg-amber px-1.5 text-[10px] text-white">{n}</span>}
              {down && <span className="ml-1.5 text-danger" title={`${t("st_shop_down")}: ${down}`}>●</span>}
            </button>
          );
        })}
      </div>
      <div className="mb-4">
        <ErrorNote message={error} />
      </div>
      <div className="grid gap-5 lg:grid-cols-[340px_1fr]">
        <Card className="!p-0 self-start">
          <div className="border-b border-line px-4 py-3 text-sm font-semibold">{t("st_inbox")}</div>
          {rows.length === 0 ? (
            <p className="p-4 text-sm text-muted" data-testid="store-empty">
              {t("st_empty")}
            </p>
          ) : (
            <ul data-testid="store-inbox">
              {rows.map((r) => {
                const active = current && rowKey(r) === rowKey(current);
                return (
                  <li key={rowKey(r)}>
                    <button
                      onClick={() => setSelected(rowKey(r))}
                      data-testid="store-claim-row"
                      data-status={r.status}
                      className={`w-full border-b border-line px-4 py-3 text-left transition last:border-b-0 ${active ? "bg-brand-soft/60" : "hover:bg-black/[0.03]"}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-sm font-medium">{r.packet?.product.title_ka ?? r.sku}</span>
                        <Badge tone={storeClaimTone(r.status)}>{t(STORE_STATUS_KEY[r.status] ?? "st_status_received")}</Badge>
                      </div>
                      <div className="mt-1 flex items-center justify-between gap-2 text-xs text-muted">
                        <span className="font-mono">
                          {r.shop} · {r.order_id}
                        </span>
                        <span className="num">{formatMoney(r.packet?.claimed_amount)}</span>
                      </div>
                      <div className="text-[11px] text-muted">{fmtTime(r.received_at)}</div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
        {current ? (
          <ClaimDetail key={rowKey(current)} row={current} onDecided={() => void reload()} />
        ) : (
          <Card>
            <p className="text-sm text-muted">{t("st_select")}</p>
          </Card>
        )}
      </div>
    </>
  );
}
