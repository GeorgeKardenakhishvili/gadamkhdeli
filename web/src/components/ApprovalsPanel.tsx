"use client";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { ApprovalCard } from "./ApprovalCard";
import { useLang } from "./LangProvider";
import { ErrorNote, PageTitle } from "./ui";
import { SignerBadge } from "./SignerBadge";

export function ApprovalsPanel() {
  const { t } = useLang();
  const { data, reload, error, loading } = usePoll(() => api.approvals(), 4000);
  return (
    <>
      <PageTitle aside={<SignerBadge />}>{t("approvals_title")}</PageTitle>
      <ErrorNote message={error} />
      {loading && <p className="text-sm text-muted">{t("loading")}</p>}
      {data && data.length === 0 && <p className="text-sm text-muted">{t("approvals_empty")}</p>}
      <div className="grid gap-5 lg:grid-cols-2">
        {data?.map((a) => <ApprovalCard key={a.id} req={a} onDone={reload} />)}
      </div>
    </>
  );
}
