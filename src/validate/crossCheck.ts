import type { Finding } from "../types";
import type { ScopeManifest } from "../authorization/scope.schema";
import { defaultCtx, type AssessCtx } from "../assessors/context";
import { readFileSync } from "node:fs";
import { categoryOf, parseNmapXml, parseProwler, parseZapBaseline, parseNessus, parseOpenvas, type RefFinding } from "./reference";

/**
 * Compare SecRecon's findings for a scope against independent read-only tools,
 * by coarse category (headers, cookie, tls, open port, CVE, cloud posture).
 * The comparison is deliberately coarse: it answers "did the other tools see a
 * problem of this kind on this asset too?", which is what tells you whether
 * SecRecon's result is corroborated — not an exact 1:1 finding match.
 */
export interface CategoryResult { category: string; secrecon: number; reference: number; agree: boolean; refTools: string[] }
export interface CrossCheck {
  ran: { zap: boolean; nmap: boolean; prowler: boolean; nessus: boolean; openvas: boolean };
  categories: CategoryResult[];
  /** Categories a reference tool flagged that SecRecon did not — candidate misses to review. */
  referenceOnly: string[];
  /** Categories SecRecon flagged that no reference tool corroborated — candidate false positives OR unique coverage. */
  secreconOnly: string[];
  notes: string[];
}

export function crossCheck(findings: Finding[], refs: RefFinding[], ran: CrossCheck["ran"], notes: string[] = []): CrossCheck {
  const secCats = new Map<string, number>();
  for (const f of findings) {
    if (f.candidate) continue;
    const c = categoryOf(f.checkId);
    if (c) secCats.set(c, (secCats.get(c) ?? 0) + 1);
  }
  const refCats = new Map<string, Set<string>>();
  for (const r of refs) {
    if (r.severity === "info" && r.category !== "network.port") continue; // info-only noise, except open-port facts
    (refCats.get(r.category) ?? refCats.set(r.category, new Set()).get(r.category)!).add(r.tool);
  }
  const all = [...new Set([...secCats.keys(), ...refCats.keys()])].sort();
  const categories = all.map((category) => ({
    category,
    secrecon: secCats.get(category) ?? 0,
    reference: refCats.get(category)?.size ? [...refs].filter((r) => r.category === category).length : 0,
    agree: (secCats.get(category) ?? 0) > 0 && (refCats.get(category)?.size ?? 0) > 0,
    refTools: [...(refCats.get(category) ?? [])],
  }));
  return {
    ran,
    categories,
    referenceOnly: all.filter((c) => !(secCats.get(c) ?? 0) && (refCats.get(c)?.size ?? 0)),
    secreconOnly: all.filter((c) => (secCats.get(c) ?? 0) && !(refCats.get(c)?.size ?? 0)),
    notes,
  };
}

/**
 * Promote a finding's confidence when an independent reference tool corroborates
 * its category (e.g. nmap confirms the service/version behind a banner-inferred
 * CVE). This directly addresses the "inferred, not confirmed" weakness: a
 * low-confidence finding becomes medium and records which tool agreed. Never
 * downgrades and never invents findings; returns a new array.
 */
export function corroborate(findings: Finding[], refs: RefFinding[]): Finding[] {
  const bump: Record<Finding["confidence"], Finding["confidence"]> = { low: "medium", medium: "high", high: "high" };
  const byCat = new Map<string, Set<string>>();
  for (const r of refs) (byCat.get(r.category) ?? byCat.set(r.category, new Set()).get(r.category)!).add(r.tool);
  return findings.map((f) => {
    if (f.confidence === "high" || f.candidate) return f;
    const cat = categoryOf(f.checkId);
    const tools = cat ? byCat.get(cat) : undefined;
    if (!tools?.size) return f;
    const label = [...tools].sort().join(", ");
    return { ...f, confidence: bump[f.confidence], evidence: [...f.evidence, `corroborated by ${label} (independent reference scan)`] };
  });
}

/** The first https/http host in scope, for ZAP/nmap. Returns null if none is suitable. */
function webHost(m: ScopeManifest): string | null {
  const a = m.assets.find((x) => x.kind === "surface" && x.type === "host");
  return a ? a.value : null;
}
function hostname(url: string): string {
  try { return new URL(url.includes("://") ? url : `https://${url}`).hostname; } catch { return url; }
}

/**
 * Run whichever reference tools are installed against the scope, read-only.
 * The scope must already have passed the ownership gate (the caller runs the
 * engagement first), so these tools only ever touch assets the operator owns.
 */
export async function runReferenceTools(m: ScopeManifest, ctx: AssessCtx = defaultCtx()): Promise<{ refs: RefFinding[]; ran: CrossCheck["ran"]; notes: string[] }> {
  const notes: string[] = [];
  const refs: RefFinding[] = [];
  const ran = { zap: false, nmap: false, prowler: false, nessus: false, openvas: false };
  const host = webHost(m);

  // Operator-run vuln scanners: SecRecon ingests the exported REPORT FILE (read-only),
  // it never runs the scan. Point the env var at the file the operator's scan produced.
  const ingest = (envVar: string, tool: "nessus" | "openvas", parse: (xml: string) => RefFinding[]) => {
    const path = ctx.env[envVar];
    if (!path) return;
    try { refs.push(...parse(readFileSync(path, "utf8"))); ran[tool] = true; }
    catch (e) { notes.push(`${tool} report not ingested: ${(e as Error).message}`); }
  };
  ingest("SECRECON_REF_NESSUS", "nessus", parseNessus);
  ingest("SECRECON_REF_OPENVAS", "openvas", parseOpenvas);

  // ZAP baseline — passive only (-I keeps it from failing the run; it does not attack).
  if (host && ctx.env.SECRECON_REF_ZAP === "1") {
    const out = await ctx.run("zap-baseline.py", ["-t", host, "-I", "-J", "/dev/stdout", "-s"], { timeoutMs: 20 * 60_000 });
    if (!out) notes.push("ZAP skipped: zap-baseline.py not installed (passive baseline only when present)");
    else {
      try { refs.push(...parseZapBaseline(JSON.parse(out.stdout.slice(out.stdout.indexOf("{"))))); ran.zap = true; }
      catch { notes.push("ZAP produced no readable JSON report"); }
    }
  }
  // nmap -sV, no exploit scripts.
  if (host && ctx.env.SECRECON_REF_NMAP === "1") {
    const out = await ctx.run("nmap", ["-sV", "-Pn", "-oX", "-", hostname(host)], { timeoutMs: 20 * 60_000 });
    if (!out) notes.push("nmap skipped: not installed");
    else { refs.push(...parseNmapXml(out.stdout)); ran.nmap = true; }
  }
  // Prowler — read-only cloud posture (uses the same read credentials from the environment).
  if (m.assets.some((a) => a.kind === "cloud") && ctx.env.SECRECON_REF_PROWLER === "1") {
    const out = await ctx.run("prowler", ["aws", "-M", "json", "--output-file", "/dev/stdout"], { timeoutMs: 40 * 60_000 });
    if (!out) notes.push("Prowler skipped: not installed");
    else { try { refs.push(...parseProwler(JSON.parse(out.stdout.slice(out.stdout.indexOf("["))))); ran.prowler = true; } catch { notes.push("Prowler produced no readable JSON"); } }
  }
  if (!ran.zap && !ran.nmap && !ran.prowler && !ran.nessus && !ran.openvas) notes.push("No reference tool ran. Install zap-baseline.py / nmap / prowler and set SECRECON_REF_ZAP / _NMAP / _PROWLER=1, or point SECRECON_REF_NESSUS / _OPENVAS at an exported scan report, to validate against them.");
  return { refs, ran, notes };
}
