import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "../types";

/**
 * Threat-intelligence enrichment (Correlate phase). Prioritise by real-world
 * exploitation, not severity alone:
 *   - CISA KEV: is the CVE being exploited in the wild?
 *   - EPSS: probability it will be exploited soon.
 *
 * Both are public feeds, cached under data/intel. The only thing sent out is
 * CVE ids (to FIRST's EPSS API). No asset name, host or finding ever leaves.
 */
const DIR = () => join(process.cwd(), "data", "intel");
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss";
const DAY = 86_400_000;
const CVE = /^CVE-\d{4}-\d{4,}$/;

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
export interface IntelDeps {
  fetchImpl?: Fetch;
  note?: (m: string) => void;
  /** Override the cache directory (tests). */
  dir?: string;
  now?: number;
}

function readJson<T>(file: string): T | null {
  try {
    return JSON.parse(readFileSync(file, "utf8")) as T;
  } catch {
    return null;
  }
}

/** Download the KEV catalogue to the cache. Called by `npm run ingest:intel` and when the cache is stale. */
export async function refreshKev(deps: IntelDeps = {}): Promise<number> {
  const dir = deps.dir ?? DIR();
  const res = await (deps.fetchImpl ?? fetch)(KEV_URL, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`KEV feed returned HTTP ${res.status}`);
  const body = (await res.json()) as { catalogVersion?: string; vulnerabilities?: { cveID?: string }[] };
  const ids = [...new Set((body.vulnerabilities ?? []).map((v) => v.cveID ?? "").filter((id) => CVE.test(id)))].sort();
  if (ids.length < 100) throw new Error(`KEV feed looks wrong (${ids.length} entries)`);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "kev.json"), JSON.stringify({ fetchedAt: new Date(deps.now ?? Date.now()).toISOString(), version: body.catalogVersion ?? "", ids }));
  return ids.length;
}

async function loadKev(deps: IntelDeps): Promise<Set<string> | null> {
  const file = join(deps.dir ?? DIR(), "kev.json");
  let cached = readJson<{ fetchedAt: string; ids: string[] }>(file);
  const stale = !cached || (deps.now ?? Date.now()) - Date.parse(cached.fetchedAt) > 7 * DAY;
  if (stale) {
    try {
      await refreshKev(deps);
      cached = readJson(file);
    } catch (e) {
      deps.note?.(`threat intel: KEV refresh failed (${(e as Error).message})${cached ? "; using the cached copy" : "; exploited-in-the-wild flags unavailable"}`);
    }
  }
  return cached ? new Set(cached.ids) : null;
}

async function loadEpss(cves: string[], deps: IntelDeps): Promise<Map<string, number>> {
  const dir = deps.dir ?? DIR();
  const file = join(dir, "epss-cache.json");
  const now = deps.now ?? Date.now();
  const cache = readJson<Record<string, { at: number; epss: number }>>(file) ?? {};
  const want = cves.filter((c) => !cache[c] || now - cache[c]!.at > DAY);
  try {
    for (let i = 0; i < want.length; i += 80) {
      const chunk = want.slice(i, i + 80);
      const res = await (deps.fetchImpl ?? fetch)(`${EPSS_URL}?cve=${chunk.join(",")}`, { signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = (await res.json()) as { data?: { cve: string; epss: string }[] };
      for (const c of chunk) cache[c] = { at: now, epss: 0 }; // not scored yet = 0, but cached so we don't re-ask
      for (const row of body.data ?? []) if (CVE.test(row.cve)) cache[row.cve] = { at: now, epss: Number(row.epss) || 0 };
    }
    if (want.length) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(file, JSON.stringify(cache));
    }
  } catch (e) {
    deps.note?.(`threat intel: EPSS lookup failed (${(e as Error).message}); ranking uses severity and KEV only`);
  }
  return new Map(cves.filter((c) => cache[c]).map((c) => [c, cache[c]!.epss]));
}

const SEV: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const EXPOSURE: Record<string, number> = { surface: 1.5, ai: 1.3, cloud: 1.2, repo: 1 };

/** severity × exposure × exploitation signal. KEV doubles; otherwise EPSS adds up to +100%. */
export function priorityOf(f: Finding): number {
  const intel = f.intel?.kev.length ? 2 : 1 + (f.intel?.epss ?? 0);
  return Math.round(SEV[f.severity] * (EXPOSURE[f.assetKind] ?? 1) * intel * 10);
}

/** Attach KEV/EPSS to findings that carry CVEs, score every finding, and return them ranked (highest first). */
export async function enrichFindings(findings: Finding[], deps: IntelDeps = {}): Promise<Finding[]> {
  const cves = [...new Set(findings.flatMap((f) => f.cves ?? []).filter((c) => CVE.test(c)))];
  if (cves.length) {
    const [kev, epss] = await Promise.all([loadKev(deps), loadEpss(cves, deps)]);
    for (const f of findings) {
      const own = (f.cves ?? []).filter((c) => CVE.test(c));
      if (!own.length) continue;
      const scores = own.map((c) => epss.get(c)).filter((n): n is number => typeof n === "number");
      f.intel = { kev: kev ? own.filter((c) => kev.has(c)) : [], epss: scores.length ? Math.max(...scores) : undefined };
      if (f.intel.kev.length) {
        f.evidence = [`EXPLOITED IN THE WILD (CISA KEV): ${f.intel.kev.slice(0, 8).join(", ")}`, ...f.evidence];
        // Known-exploited is at least high, whatever the base score says.
        if (SEV[f.severity] < SEV.high) f.severity = "high";
      }
    }
  }
  for (const f of findings) f.priority = priorityOf(f);
  return findings.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
}

export const intelCacheExists = (dir = DIR()) => existsSync(join(dir, "kev.json"));
