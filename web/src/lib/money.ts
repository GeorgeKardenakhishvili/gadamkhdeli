import type { Money } from "@/types/contracts";

/** Format integer tetri as "2 399.00 ₾" (space thousands separator, always 2 decimals). */
export function formatGel(minor: number): string {
  const neg = minor < 0;
  const abs = Math.abs(Math.trunc(minor));
  const whole = Math.floor(abs / 100)
    .toString()
    .replace(/\B(?=(\d{3})+(?!\d))/g, " ");
  const cents = (abs % 100).toString().padStart(2, "0");
  return `${neg ? "-" : ""}${whole}.${cents} ₾`;
}

export function formatMoney(m: Money | null | undefined): string {
  return m ? formatGel(m.amount_minor) : "—";
}

/** Parse a user-typed GEL amount ("2399", "2 399.5", "2399,50") into integer tetri. Null when invalid. */
export function parseGelToMinor(input: string): number | null {
  const s = input.replace(/\s/g, "").replace(",", ".").replace("₾", "");
  if (!/^\d+(\.\d{1,2})?$/.test(s)) return null;
  const [w, f = ""] = s.split(".");
  return Number(w) * 100 + Number(f.padEnd(2, "0"));
}
