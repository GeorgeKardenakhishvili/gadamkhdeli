"use client";
import type { Claim, ClaimAssessment, ClaimScreening, RuleHit } from "@/types/contracts";
import { claimTimeline, damageTypeKey, pctTone, routingLines, screeningFlags, type StepState } from "@/lib/claims";
import { claimStatusKey } from "@/lib/status";
import type { Tone } from "@/lib/status";
import { useLang } from "./LangProvider";
import { Badge } from "./ui";

const BAR: Record<Tone, string> = {
  green: "bg-brand",
  amber: "bg-amber",
  red: "bg-danger",
  blue: "bg-info",
  gray: "bg-black/20",
};

export function ConfidenceBar({ pct, label }: { pct: number | null | undefined; label: string }) {
  const v = typeof pct === "number" ? Math.max(0, Math.min(100, pct)) : null;
  return (
    <div className="flex items-center gap-2 text-xs" aria-label={`${label} ${v ?? "—"}%`}>
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-black/10">
        <div className={`h-full ${BAR[pctTone(v)]}`} style={{ width: `${v ?? 0}%` }} />
      </div>
      <span className="num font-mono text-muted">{v ?? "—"}%</span>
    </div>
  );
}

/** The AI assessment card: advisory only, never decisive. */
export function AssessmentCard({ a, compact = false }: { a: ClaimAssessment | null | undefined; compact?: boolean }) {
  const { t } = useLang();
  if (!a) return null;
  const ok = a.status === "ok";
  return (
    <div className="space-y-2 rounded-xl border border-info/20 bg-info-soft/40 p-3 text-sm" data-testid="assessment-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <b>{t("st_ai_title")}</b>
        <span className="font-mono text-[10px] text-muted">
          {t("st_model")}: {a.model}
        </span>
      </div>
      {!ok ? (
        <p className="text-amber">
          {t("st_ai_unavailable")}
          {a.error ? <span className="block font-mono text-[10px] text-muted">{a.error}</span> : null}
        </p>
      ) : (
        <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1.5">
          <dt className="text-muted">{t("st_matches_order")}</dt>
          <dd className="flex flex-wrap items-center gap-2">
            <Badge tone={a.matches_order ? "green" : "red"}>{a.matches_order ? t("c_yes") : t("c_no")}</Badge>
            <ConfidenceBar pct={a.match_confidence} label={t("c_confidence")} />
          </dd>
          <dt className="text-muted">{t("st_damage")}</dt>
          <dd className="flex flex-wrap items-center gap-2">
            <Badge tone={a.damage_visible ? "amber" : "gray"}>{t(damageTypeKey(a.damage_type))}</Badge>
            <ConfidenceBar pct={a.damage_confidence} label={t("c_confidence")} />
          </dd>
          {!compact && (
            <>
              <dt className="text-muted">{t("st_text_in_image")}</dt>
              <dd className="break-words font-mono text-xs">{a.text_in_image ? `“${a.text_in_image}”` : <span className="text-muted">{t("st_no_text")}</span>}</dd>
            </>
          )}
          {a.summary_ka && (
            <>
              <dt className="text-muted">{t("st_summary")}</dt>
              <dd className="break-words">{a.summary_ka}</dd>
            </>
          )}
        </dl>
      )}
      <p className="border-t border-info/15 pt-2 text-xs font-medium text-info">ⓘ {t("st_ai_advisory")}</p>
    </div>
  );
}

export function ScreeningPanel({ s }: { s: ClaimScreening | null | undefined }) {
  const { t } = useLang();
  if (!s) return null;
  const flags = screeningFlags(s);
  return (
    <div className="space-y-2 rounded-xl border border-line p-3 text-sm" data-testid="screening">
      <b>{t("st_fw_title")}</b>
      {flags.length === 0 && s.clean ? (
        <p>
          <Badge tone="green">✓ {t("st_fw_clean")}</Badge>
        </p>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {flags.map((f) => (
            <Badge key={f} tone="red">
              ⚠ {t(f)}
            </Badge>
          ))}
          {(s.rule_ids ?? []).map((r) => (
            <Badge key={r} tone="gray">
              <span className="font-mono">{r}</span>
            </Badge>
          ))}
        </div>
      )}
    </div>
  );
}

export function RoutingReasons({ hits, title }: { hits: RuleHit[] | null | undefined; title?: string }) {
  const { t, lang } = useLang();
  const lines = routingLines(hits, lang);
  return (
    <div className="space-y-2 rounded-xl border border-amber/30 bg-amber-soft/40 p-3 text-sm" data-testid="routing-reasons">
      <b>{title ?? t("st_why_title")}</b>
      {lines.length === 0 ? (
        <p className="text-muted">{t("st_why_none")}</p>
      ) : (
        <ul className="space-y-1.5">
          {lines.map((l, i) => (
            <li key={`${l.rule_id}-${i}`} className="flex gap-2">
              <span className={l.tone === "green" ? "text-brand" : "text-amber"}>{l.tone === "green" ? "✓" : "→"}</span>
              <span>
                <span>{l.text}</span>
                {l.detail && <span className="block text-xs text-muted">{l.detail}</span>}
                <span className="font-mono text-[10px] text-muted">{l.rule_id}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

const DOT: Record<StepState, string> = {
  done: "border-brand bg-brand text-white",
  current: "border-info bg-info-soft text-info animate-pulse",
  pending: "border-line bg-white text-muted",
  failed: "border-danger bg-danger text-white",
  attention: "border-amber bg-amber-soft text-amber",
};

export function ClaimTimeline({ claim }: { claim: Pick<Claim, "status" | "store_claim_id"> }) {
  const { t } = useLang();
  const steps = claimTimeline(claim);
  return (
    <ol className="flex flex-wrap items-center gap-x-1 gap-y-2 text-xs" data-testid="claim-timeline" data-status={claim.status}>
      {steps.map((s, i) => {
        const k = claimStatusKey(s.status);
        return (
          <li key={s.status} className="flex items-center gap-1" data-state={s.state}>
            <span className={`flex h-5 w-5 items-center justify-center rounded-full border text-[10px] font-bold ${DOT[s.state]}`}>
              {s.state === "done" ? "✓" : s.state === "failed" ? "✗" : s.state === "attention" ? "!" : i + 1}
            </span>
            <span className={s.state === "pending" ? "text-muted" : "font-medium"}>{k ? t(k) : s.status}</span>
            {i < steps.length - 1 && <span className="mx-1 text-muted">›</span>}
          </li>
        );
      })}
    </ol>
  );
}
