/** Allow-list for checkout redirects: Flitt hosted page or the configured payments origin. */
export function isAllowedCheckoutUrl(url: string | null | undefined, paymentsOrigin: string): boolean {
  if (!url) return false;
  if (url.startsWith("https://pay.flitt.com/")) return true;
  const o = paymentsOrigin.replace(/\/$/, "");
  return !!o && url.startsWith(`${o}/`);
}
