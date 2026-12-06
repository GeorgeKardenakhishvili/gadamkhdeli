"use client";
import { useEffect, useState } from "react";
import { getUserSigner } from "@/lib/signer";
import { useLang } from "./LangProvider";
import { Badge, MockBadge } from "./ui";

/** Shows which signer will be used; labels the MOCK fallback. */
export function SignerBadge() {
  const { t } = useLang();
  const [kind, setKind] = useState<"webcrypto" | "mock" | null>(null);
  useEffect(() => {
    getUserSigner().then((s) => setKind(s.kind)).catch(() => setKind(null));
  }, []);
  if (!kind) return null;
  return kind === "mock" ? (
    <span className="inline-flex items-center gap-1">
      <MockBadge label="MOCK" /> <span className="text-xs text-muted">{t("signer_mock")}</span>
    </span>
  ) : (
    <Badge tone="green">{t("signer_webcrypto")}</Badge>
  );
}
