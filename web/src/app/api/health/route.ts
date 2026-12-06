import { serviceUrl, type ServiceName } from "@/lib/server/upstream";

const SERVICES: ServiceName[] = ["agent", "control", "payments", "postpurchase"];

export async function GET() {
  const entries = await Promise.all(
    SERVICES.map(async (s) => {
      try {
        const r = await fetch(`${serviceUrl(s)}/health`, { cache: "no-store", signal: AbortSignal.timeout(1500) });
        return [s, r.ok] as const;
      } catch {
        return [s, false] as const;
      }
    }),
  );
  return Response.json(Object.fromEntries(entries));
}
