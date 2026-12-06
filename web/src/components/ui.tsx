"use client";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import type { Tone } from "@/lib/status";
import { useLang } from "./LangProvider";

const TONES: Record<Tone, string> = {
  green: "bg-brand-soft text-brand border-brand/25",
  red: "bg-danger-soft text-danger border-danger/25",
  amber: "bg-amber-soft text-amber border-amber/30",
  blue: "bg-info-soft text-info border-info/25",
  gray: "bg-black/5 text-muted border-black/10",
};

export function Badge({ tone = "gray", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}

export function MockBadge({ label }: { label?: string }) {
  const { t } = useLang();
  return (
    <span
      data-testid="mock-badge"
      className="inline-flex items-center rounded border border-dashed border-amber/60 bg-amber-soft px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wider text-amber"
    >
      {label ?? t("mock")}
    </span>
  );
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-2xl border border-line bg-card p-5 shadow-[0_1px_0_rgba(20,33,61,0.04),0_8px_24px_-16px_rgba(20,33,61,0.25)] ${className}`}>
      {children}
    </section>
  );
}

export function PageTitle({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-5 flex items-center justify-between gap-3">
      <h1 className="text-2xl font-bold tracking-tight">{children}</h1>
      {aside}
    </div>
  );
}

type Variant = "primary" | "danger" | "ghost";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-brand text-brand-ink hover:brightness-110",
  danger: "bg-danger text-white hover:brightness-110",
  ghost: "border border-line bg-white text-ink hover:bg-black/5",
};

export function Button({
  variant = "primary",
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      {...rest}
      className={`rounded-xl px-4 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-45 ${VARIANTS[variant]} ${className}`}
    />
  );
}

export function ErrorNote({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-sm text-danger">
      {message}
    </p>
  );
}

export const inputCls =
  "w-full rounded-xl border border-line bg-white px-3 py-2 text-sm outline-none focus:border-brand focus:ring-2 focus:ring-brand/20";
