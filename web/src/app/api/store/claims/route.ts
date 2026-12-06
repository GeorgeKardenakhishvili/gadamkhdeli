import { allStoreClaims } from "@/lib/server/store";

/** MOCK store console inbox: every shop's claims (DEMO_MODE upstream only). */
export async function GET(req: Request) {
  return allStoreClaims(req);
}
