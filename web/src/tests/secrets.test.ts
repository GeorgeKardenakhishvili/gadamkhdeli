// @vitest-environment node
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");
const SECRETS = ["SERVICE_TOKEN", "STORE_CONSOLE_TOKEN", "x-store-console-token", "USER_SESSION_SECRET", "dev-internal-token", "dev-web-token", "dev-user-session-secret"];

function walk(dir: string, out: string[] = []): string[] {
  for (const f of readdirSync(dir)) {
    const p = path.join(dir, f);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

describe("browser never sees service secrets", () => {
  const files = walk(SRC).filter((f) => /\.(ts|tsx)$/.test(f) && !f.endsWith(".test.ts") && !f.endsWith(".test.tsx"));
  const serverOnly = (f: string) => f === path.join(SRC, "proxy.ts") || f.includes(`${path.sep}lib${path.sep}server${path.sep}`) || f.includes(`${path.sep}app${path.sep}api${path.sep}`);

  it("no client-reachable module references secrets", () => {
    const offenders = files.filter((f) => !serverOnly(f)).filter((f) => SECRETS.some((s) => readFileSync(f, "utf8").includes(s)));
    expect(offenders).toEqual([]);
  });

  it("client modules never import server-only code", () => {
    const offenders = files
      .filter((f) => !serverOnly(f))
      .filter((f) => /from "@\/lib\/server|node:crypto/.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("built client bundle (if present) contains no secrets", () => {
    const dir = path.resolve(SRC, "..", ".next", "static");
    if (!existsSync(dir)) return;
    const offenders = walk(dir)
      .filter((f) => /\.(js|css|html)$/.test(f))
      .filter((f) => SECRETS.some((s) => readFileSync(f, "utf8").includes(s)));
    expect(offenders).toEqual([]);
  });
});
