"use client";
import Link from "next/link";
import type { RunEvent } from "@/types/contracts";
import { eventDecision, eventFirewall, extractTrueCost, parseTerminal } from "@/lib/status";
import { useLang } from "./LangProvider";
import { TrueCostCard } from "./TrueCostCard";
import { Badge } from "./ui";
import type { Key } from "@/lib/i18n";

const FW_TONE = { clean: "green", allow: "green", suspicious: "amber", escalate: "amber", malicious: "red", block: "red" } as const;

function FirewallBadge({ v }: { v: keyof typeof FW_TONE }) {
  const { t } = useLang();
  return (
    <Badge tone={FW_TONE[v]}>
      {t("firewall")}: {t(`fw_${v}` as Key)}
    </Badge>
  );
}

function Dot({ tone }: { tone: string }) {
  return <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${tone}`} />;
}

export function RunEventItem({ ev }: { ev: RunEvent }) {
  const { t } = useLang();
  const fw = eventFirewall(ev.data);
  const tc = ev.type === "true_cost" || ev.type === "offer_found" ? extractTrueCost(ev.data) : null;
  const withheld = ev.type === "offer_withheld";
  const isDecision = ev.type === "purchase_decision";
  const outcome = isDecision ? eventDecision(ev.data) : null;
  const terminal = ["run_finished", "run_exhausted", "run_failed"].includes(ev.type) ? parseTerminal(ev.data) : null;

  const dotTone = withheld || ev.type === "run_failed" ? "bg-danger" : ev.type === "thinking" ? "bg-info" : isDecision ? "bg-brand" : "bg-ink/30";

  return (
    <li
      data-testid={`run-event-${ev.type}`}
      className={`flex gap-3 rounded-xl p-3 ${withheld ? "border border-danger/30 bg-danger-soft" : "bg-white/60"}`}
    >
      <Dot tone={dotTone} />
      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          {withheld && <Badge tone="red">{t("withheld")}</Badge>}
          {ev.type === "thinking" && <Badge tone="blue">{t("rationale")}</Badge>}
          {fw && <FirewallBadge v={fw} />}
          <span className="text-sm">{ev.text_ka}</span>
        </div>
        {tc && <TrueCostCard tc={tc} />}
        {isDecision && outcome && (
          <div className="flex flex-wrap items-center gap-3">
            <Badge tone={outcome === "authorized" ? "green" : outcome === "denied" ? "red" : "amber"}>
              {t(`decision_${outcome}` as Key)}
            </Badge>
            {outcome === "approval_required" && (
              <Link className="text-sm font-semibold text-brand underline" href="/approvals">
                {t("go_approvals")}
              </Link>
            )}
            {outcome === "authorized" && (
              <Link className="text-sm font-semibold text-brand underline" href="/orders">
                {t("go_orders")}
              </Link>
            )}
          </div>
        )}
        {terminal && (
          <div className="space-y-2">
            {terminal.rationale?.why_chosen_ka && (
              <p className="rounded-lg bg-brand-soft p-2 text-sm">
                <b>{t("why_chosen")}: </b>
                {terminal.rationale.why_chosen_ka}
              </p>
            )}
            {terminal.offers.map((o, i) =>
              o.true_cost ? (
                <TrueCostCard key={i} tc={o.true_cost} title={o.title_ka ?? o.sku} note={o.breakdown_ka} />
              ) : null,
            )}
            {terminal.withheld.map((w, i) => (
              <div key={i} className="rounded-lg border border-danger/30 bg-danger-soft p-2 text-sm text-danger">
                <Badge tone="red">{t("withheld")}</Badge> {String(w.reason_ka ?? w.reason ?? w.sku ?? "")}
              </div>
            ))}
          </div>
        )}
      </div>
    </li>
  );
}

export function RunTimeline({ events }: { events: RunEvent[] }) {
  const { t } = useLang();
  if (!events.length) return <p className="text-sm text-muted">{t("timeline_empty")}</p>;
  return (
    <ol className="space-y-2" aria-label={t("timeline")}>
      {events.map((e) => (
        <RunEventItem key={e.seq} ev={e} />
      ))}
    </ol>
  );
}
