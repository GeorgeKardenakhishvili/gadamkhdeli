"use client";
import { isAllowedCheckoutUrl } from "@/lib/checkout";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { formatMoney } from "@/lib/money";
import type { Hold, HoldStatus } from "@/types/contracts";
import type { Key } from "@/lib/i18n";
import type { Tone } from "@/lib/status";
import { useLang } from "./LangProvider";
import { Badge, MockBadge } from "./ui";

const FINAL: HoldStatus[] = ["captured", "released", "declined", "expired", "unavailable"];
const TONE: Record<HoldStatus, Tone> = {
  created: "amber",
  processing: "amber",
  authorized: "green",
  captured: "green",
  released: "gray",
  declined: "red",
  expired: "gray",
  unavailable: "gray",
};

export function isFinalHold(h: Hold | null): boolean {
  return h === null || FINAL.includes(h.status);
}

/** D12 payment hold: the one human step (authorise once), then its amounts. */
export function HoldView({ hold, compact = false }: { hold: Hold; compact?: boolean }) {
  const { t } = useLang();
  const waiting = hold.status === "created" || hold.status === "processing";
  const url = hold.checkout_url ?? null;
  const urlOk =
    !!url && (isAllowedCheckoutUrl(url, "") || (hold as { checkout_url_allowed?: boolean }).checkout_url_allowed === true);
  const mock = !!url && url.includes("/v1/mock/checkout/");
  return (
    <div
      className="space-y-2 rounded-xl border border-brand/25 bg-white/80 p-3 text-sm"
      data-testid="hold-step"
      data-hold-status={hold.status}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold">{t("hold_title")}</span>
        <div className="flex items-center gap-2">
          {mock && <MockBadge />}
          <Badge tone={TONE[hold.status]}>{t(`hold_status_${hold.status}` as Key)}</Badge>
        </div>
      </div>
      {waiting && !compact && <p className="text-xs text-muted">{t("hold_explain")}</p>}
      {waiting && urlOk && (
        <a
          href={url!}
          target="_blank"
          rel="noopener noreferrer"
          data-testid="hold-link"
          className="inline-block rounded-xl bg-brand px-4 py-2 text-sm font-semibold text-white hover:brightness-110"
        >
          {t("hold_authorise")}
        </a>
      )}
      {hold.status !== "unavailable" && (
        <dl className="grid grid-cols-3 gap-2 text-xs" data-testid="hold-amounts">
          <div>
            <dt className="text-muted">{t("hold_amount")}</dt>
            <dd className="num font-semibold">{formatMoney(hold.amount)}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("hold_captured")}</dt>
            <dd className="num font-semibold" data-testid="hold-captured">
              {formatMoney(hold.captured ?? { amount_minor: 0, currency: "GEL" })}
            </dd>
          </div>
          <div>
            <dt className="text-muted">{t("hold_released")}</dt>
            <dd className="num font-semibold" data-testid="hold-released">
              {formatMoney(hold.released ?? { amount_minor: 0, currency: "GEL" })}
            </dd>
          </div>
        </dl>
      )}
    </div>
  );
}

async function loadHold(intentId: string): Promise<Hold | null> {
  try {
    return await api.hold(intentId);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null; // signed without a hold (D5)
    throw e;
  }
}

/** Polls the mandate's hold until it is final. Renders nothing when the mandate has none. */
export function HoldStep({ intentId, compact = false }: { intentId: string; compact?: boolean }) {
  const { data } = usePoll(() => loadHold(intentId), 2500, isFinalHold);
  if (!data) return null;
  return <HoldView hold={data} compact={compact} />;
}
