"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Key } from "@/lib/i18n";
import { useLang } from "./LangProvider";
import { MockBadge } from "./ui";

const LINKS: Array<{ href: string; key: Key }> = [
  { href: "/", key: "nav_chat" },
  { href: "/mandates", key: "nav_mandates" },
  { href: "/approvals", key: "nav_approvals" },
  { href: "/orders", key: "nav_orders" },
  { href: "/audit", key: "nav_audit" },
  { href: "/products", key: "nav_products" },
  { href: "/store", key: "nav_store" },
  { href: "/admin/demo", key: "nav_admin" },
];

export function HealthDots() {
  const { t } = useLang();
  const [h, setH] = useState<Record<string, boolean>>({});
  useEffect(() => {
    let live = true;
    const tick = () => api.health().then((r) => live && setH(r)).catch(() => live && setH({}));
    tick();
    const id = setInterval(tick, 10000);
    return () => {
      live = false;
      clearInterval(id);
    };
  }, []);
  const names = ["agent", "control", "payments", "postpurchase"];
  return (
    <div className="flex items-center gap-2 text-xs text-muted" aria-label={t("health")}>
      {names.map((n) => (
        <span key={n} className="inline-flex items-center gap-1" title={n}>
          <span
            data-testid={`health-${n}`}
            data-up={h[n] ? "1" : "0"}
            className={`h-2 w-2 rounded-full ${h[n] ? "bg-emerald-500" : "bg-red-400"}`}
          />
          <span className="hidden lg:inline">{n}</span>
        </span>
      ))}
    </div>
  );
}

export function Nav() {
  const pathname = usePathname();
  const { t, lang, setLang } = useLang();
  return (
    <header className="sticky top-0 z-20 border-b border-line bg-paper/85 backdrop-blur">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
        <Link href="/" className="flex items-baseline gap-2">
          <span className="text-xl font-extrabold tracking-tight text-brand">{t("appName")}</span>
          <span className="hidden text-xs text-muted sm:inline">{t("tagline")}</span>
        </Link>
        <nav className="flex flex-1 flex-wrap gap-1">
          {LINKS.map((l) => {
            const active = l.href === "/" ? pathname === "/" : pathname.startsWith(l.href);
            return (
              <Link
                key={l.href}
                href={l.href}
                className={`rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                  active ? "bg-ink text-white" : "text-ink/70 hover:bg-black/5"
                }`}
              >
                {t(l.key)}
              </Link>
            );
          })}
        </nav>
        <HealthDots />
        <button
          onClick={() => setLang(lang === "ka" ? "en" : "ka")}
          className="rounded-lg border border-line bg-white px-2.5 py-1 text-xs font-bold"
          aria-label="language"
        >
          {lang === "ka" ? "EN" : "ქარ"}
        </button>
      </div>
      <div className="flex items-center justify-center gap-2 border-t border-line bg-amber-soft/60 px-4 py-1 text-xs text-amber">
        <MockBadge />
        <span>{t("mock_banner")}</span>
      </div>
    </header>
  );
}
