"use client";
import { Fragment, useMemo, useState } from "react";
import type { AuditEvent, AuditVerifyResult } from "@/types/contracts";
import { auditDetails, auditMatches, auditTone } from "@/lib/auditSummary";
import { api, ApiError } from "@/lib/api";
import { useAuditStream } from "@/lib/hooks";
import { useLang } from "./LangProvider";
import { Badge, Button, Card, ErrorNote, MockBadge, PageTitle } from "./ui";

export function VerifyResult({ r }: { r: AuditVerifyResult }) {
  const { t } = useLang();
  return r.ok ? (
    <Badge tone="green">
      <span data-testid="verify-ok">✓ {t("audit_ok")}</span> · {t("audit_length")}: {r.length}
    </Badge>
  ) : (
    <Badge tone="red">
      <span data-testid="verify-bad">✗ {t("audit_bad")}: {r.first_bad_seq ?? "?"}</span>
    </Badge>
  );
}

export function AuditPanel() {
  const { t } = useLang();
  // Newest 500: seqs are contiguous from 1, so the chain length is the last seq.
  const { events, live } = useAuditStream(async () => {
    const { length } = await api.verifyAudit();
    return api.audit(Math.max(0, length - 500), 500);
  });
  const [query, setQuery] = useState("");
  const [type, setType] = useState("");
  const [problemsOnly, setProblemsOnly] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const types = useMemo(() => [...new Set(events.map((e) => e.type))].sort(), [events]);
  const shown = useMemo(
    () =>
      [...events]
        .reverse()
        .filter((e) => (!type || e.type === type) && (!problemsOnly || auditTone(e) === "red") && auditMatches(e, query)),
    [events, type, problemsOnly, query],
  );
  const [result, setResult] = useState<AuditVerifyResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [seq, setSeq] = useState("");

  const fail = (e: unknown) => setError(e instanceof ApiError ? e.title : t("error_generic"));
  const verify = () => api.verifyAudit().then(setResult).catch(fail);
  const tamper = () => {
    const n = Number(seq || events[Math.floor(events.length / 2)]?.seq);
    if (!Number.isInteger(n)) return;
    api.tamper(n).then(() => setError(null)).catch(fail);
  };

  return (
    <>
      <PageTitle aside={<Badge tone={live ? "green" : "gray"}>{live ? `● ${t("audit_live")}` : "○"}</Badge>}>
        {t("audit_title")}
      </PageTitle>
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={verify}>{t("audit_verify")}</Button>
          {result && <VerifyResult r={result} />}
          <div className="ml-auto flex items-center gap-2">
            <MockBadge />
            <input
              className="w-20 rounded-lg border border-line bg-white px-2 py-1.5 text-sm"
              placeholder={t("audit_tamper_seq")}
              value={seq}
              onChange={(e) => setSeq(e.target.value)}
              inputMode="numeric"
            />
            <Button variant="danger" onClick={tamper}>{t("audit_tamper")}</Button>
          </div>
        </div>
        <div className="mt-2"><ErrorNote message={error} /></div>
      </Card>
      <Card className="mb-3 !py-3">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <input
            className="min-w-56 flex-1 rounded-lg border border-line bg-white px-3 py-1.5"
            placeholder={t("audit_search")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            data-testid="audit-search"
          />
          <select
            className="rounded-lg border border-line bg-white px-2 py-1.5"
            value={type}
            onChange={(e) => setType(e.target.value)}
            data-testid="audit-type"
          >
            <option value="">{t("audit_all_types")}</option>
            {types.map((x) => (
              <option key={x} value={x}>{x}</option>
            ))}
          </select>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={problemsOnly} onChange={(e) => setProblemsOnly(e.target.checked)} />
            {t("audit_problems_only")}
          </label>
          <span className="text-xs text-muted">{shown.length} / {events.length}</span>
        </div>
      </Card>
      <Card className="overflow-x-auto !p-0">
        <table className="w-full text-sm" data-testid="audit-table">
          <thead className="bg-ink text-left text-xs text-white">
            <tr>
              <th className="px-3 py-2">seq</th>
              <th className="px-2 py-2">{t("audit_col_time")}</th>
              <th className="px-2 py-2">{t("audit_col_type")}</th>
              <th className="px-2 py-2">{t("audit_col_actor")}</th>
              <th className="px-2 py-2">{t("audit_col_codes")}</th>
              <th className="px-2 py-2 pr-3">{t("audit_col_details")}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <AuditRow
                key={e.seq}
                e={e}
                bad={!!result && !result.ok && e.seq === result.first_bad_seq}
                open={open === e.seq}
                onToggle={() => setOpen(open === e.seq ? null : e.seq)}
              />
            ))}
          </tbody>
        </table>
        {shown.length === 0 && <p className="p-4 text-sm text-muted">{t("empty")}</p>}
      </Card>
    </>
  );
}

function AuditRow({ e, bad, open, onToggle }: { e: AuditEvent; bad: boolean; open: boolean; onToggle: () => void }) {
  const { t } = useLang();
  const d = auditDetails(e);
  const tone = auditTone(e);
  return (
    <Fragment>
      <tr
        className={`cursor-pointer border-t border-line align-top hover:bg-black/[0.03] ${bad ? "bg-danger-soft" : ""}`}
        onClick={onToggle}
        data-testid="audit-row"
        aria-expanded={open}
      >
        <td className="num px-3 py-2 font-mono">
          <span className="mr-1 text-muted">{open ? "▾" : "▸"}</span>
          {e.seq}
        </td>
        <td className="num whitespace-nowrap px-2 py-2 text-xs text-muted">{new Date(e.ts).toLocaleTimeString()}</td>
        <td className="px-2 py-2">
          <Badge tone={tone}>{e.type}</Badge>
        </td>
        <td className="px-2 py-2 text-xs">{e.actor}</td>
        <td className="px-2 py-2" data-testid="audit-codes">
          <div className="flex max-w-64 flex-wrap gap-1">
            {d.outcome && <Badge tone={tone}>{d.outcome}</Badge>}
            {d.rules.slice(0, 8).map((r) => (
              <span key={r} className="rounded bg-ink/10 px-1.5 py-0.5 font-mono text-[11px]">{r}</span>
            ))}
            {d.rules.length > 8 && <span className="text-[11px] text-muted">+{d.rules.length - 8}</span>}
          </div>
        </td>
        <td className="px-2 py-2 pr-3 text-xs">
          <div className="space-y-0.5">
            {d.source && <div className="font-mono text-[11px]">{d.source}</div>}
            {d.text && <div>{d.text}</div>}
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-muted">
              {d.confidence !== null && <span>{t("audit_confidence")}: {d.confidence}%</span>}
              {d.amounts.map(([k, v]) => (
                <span key={k}>{k}: <span className="num font-semibold text-ink">{v}</span></span>
              ))}
              {d.ids.map(([k, v]) => (
                <span key={k}>{k}: <span className="font-mono">{v}</span></span>
              ))}
            </div>
          </div>
        </td>
      </tr>
      {open && (
        <tr className="bg-black/[0.02]" data-testid="audit-expanded">
          <td colSpan={6} className="px-3 pb-3 pt-1">
            <dl className="mb-2 grid gap-x-4 gap-y-1 text-[11px] sm:grid-cols-[auto_1fr]">
              <dt className="text-muted">{t("audit_col_time")}</dt>
              <dd className="num">{new Date(e.ts).toLocaleString()}</dd>
              <dt className="text-muted">trace</dt>
              <dd className="break-all font-mono">{e.trace_id ?? "—"}</dd>
              <dt className="text-muted">hash</dt>
              <dd className="break-all font-mono">{e.hash}</dd>
              <dt className="text-muted">prev_hash</dt>
              <dd className="break-all font-mono">{e.prev_hash}</dd>
            </dl>
            <pre className="max-h-80 overflow-auto rounded-lg bg-ink p-3 text-[11px] leading-relaxed text-white">
              {JSON.stringify(e.payload ?? {}, null, 2)}
            </pre>
          </td>
        </tr>
      )}
    </Fragment>
  );
}
