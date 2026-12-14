import type { AssessCtx } from "./context";

/**
 * Known-vulnerability lookup against OSV (https://osv.dev), the open
 * vulnerability database behind `npm audit`-style tooling. Only package names
 * and versions from the lockfile are sent: no source code, no repo name.
 */

export interface Dep {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI";
}
export interface VulnHit {
  dep: Dep;
  id: string;
  aliases: string[];
  /** GHSA-style: CRITICAL | HIGH | MODERATE | LOW | UNKNOWN */
  severity: string;
  summary: string;
  /** The lowest version OSV lists as fixing this advisory above the installed version, if any. */
  fixed?: string;
}

type OsvVuln = {
  aliases?: string[];
  summary?: string;
  database_specific?: { severity?: string };
  affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { events?: { fixed?: string }[] }[] }[];
};

/** Compare dotted numeric versions (1.2.10 > 1.2.6); pre-release suffixes are ignored. */
function cmpVersion(a: string, b: string): number {
  const pa = a.split(/[.+-]/).map((x) => parseInt(x, 10) || 0), pb = b.split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
}

/** The first fixed version above `installed` for this package, from OSV's affected ranges. */
export function fixedVersion(v: OsvVuln, dep: Dep): string | undefined {
  const fixes = (v.affected ?? [])
    .filter((a) => a.package?.name === dep.name && (!a.package?.ecosystem || a.package.ecosystem === dep.ecosystem))
    .flatMap((a) => (a.ranges ?? []).flatMap((r) => (r.events ?? []).map((e) => e.fixed).filter((f): f is string => !!f)))
    .filter((f) => cmpVersion(f, dep.version) > 0)
    .sort(cmpVersion);
  return fixes[0];
}

const OSV = "https://api.osv.dev/v1";
const BATCH = 500;
const MAX_DETAILS = 60;

/** Every installed package@version from an npm lockfile (v1, v2 or v3). */
export function depsFromNpmLock(lock: unknown): Dep[] {
  const seen = new Map<string, Dep>();
  const add = (name: string, version: unknown) => {
    if (typeof version === "string" && /^\d/.test(version)) seen.set(`${name}@${version}`, { name, version, ecosystem: "npm" });
  };
  const l = lock as { packages?: Record<string, { version?: string; link?: boolean; name?: string }>; dependencies?: Record<string, unknown> };
  for (const [path, info] of Object.entries(l.packages ?? {})) {
    if (!path || info.link) continue; // "" is the project itself
    add(info.name ?? path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length), info.version);
  }
  const walkV1 = (deps: Record<string, unknown> | undefined) => {
    for (const [name, raw] of Object.entries(deps ?? {})) {
      const d = raw as { version?: string; dependencies?: Record<string, unknown> };
      add(name, d.version);
      walkV1(d.dependencies);
    }
  };
  if (!l.packages) walkV1(l.dependencies);
  return [...seen.values()];
}

/** Exact pins (name==version) from a requirements.txt. Ranges can't be checked. */
export function depsFromRequirements(text: string): Dep[] {
  const out: Dep[] = [];
  for (const line of text.split("\n")) {
    const m = line.trim().match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([0-9][^\s;#]*)/);
    if (m) out.push({ name: m[1]!, version: m[2]!, ecosystem: "PyPI" });
  }
  return out;
}

async function postJson<T>(ctx: AssessCtx, url: string, body: unknown): Promise<T> {
  const res = await ctx.fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
  return (await res.json()) as T;
}

/** Look up every dep; returns one hit per (dep, vulnerability). Null if OSV can't be reached. */
export async function queryOsv(deps: Dep[], ctx: AssessCtx): Promise<VulnHit[] | null> {
  const pairs: { dep: Dep; id: string }[] = [];
  try {
    for (let i = 0; i < deps.length; i += BATCH) {
      const chunk = deps.slice(i, i + BATCH);
      const { results } = await postJson<{ results: { vulns?: { id: string }[] }[] }>(ctx, `${OSV}/querybatch`, {
        queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })),
      });
      results.forEach((r, j) => { for (const v of r.vulns ?? []) pairs.push({ dep: chunk[j]!, id: v.id }); });
    }
  } catch (e) {
    ctx.note(`dependency check skipped: ${(e as Error).message || "OSV unreachable"}`);
    return null;
  }

  // Details (severity, CVE aliases, summary) for a bounded number of distinct advisories.
  const details = new Map<string, { aliases: string[]; severity: string; summary: string; raw: OsvVuln }>();
  const ids = [...new Set(pairs.map((p) => p.id))].slice(0, MAX_DETAILS);
  await Promise.all(
    ids.map(async (id) => {
      try {
        const res = await ctx.fetchImpl(`${OSV}/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(20_000) });
        if (!res.ok) return;
        const v = (await res.json()) as OsvVuln;
        details.set(id, { aliases: v.aliases ?? [], severity: (v.database_specific?.severity ?? "UNKNOWN").toUpperCase(), summary: (v.summary ?? "").slice(0, 160), raw: v });
      } catch {
        /* keep the bare id */
      }
    }),
  );
  return pairs.map(({ dep, id }) => {
    const d = details.get(id);
    if (!d) return { dep, id, aliases: [], severity: "UNKNOWN", summary: "" };
    const fixed = fixedVersion(d.raw, dep);
    return { dep, id, aliases: d.aliases, severity: d.severity, summary: d.summary, ...(fixed ? { fixed } : {}) };
  });
}
