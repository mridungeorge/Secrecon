import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { basename, relative } from "node:path";
import { parse as parseYaml } from "yaml";
import type { Finding, Severity } from "../types";
import type { AssessCtx } from "./context";
import type { Dep } from "./osv";

/**
 * AppSec breadth over an already-cloned, in-scope repository (read-only):
 *   SAST       Semgrep           (if installed)
 *   IaC        Trivy config      (if installed)
 *   Containers Trivy image       (if installed; images referenced by the repo)
 *   API        OpenAPI spec review (built in)
 *   SCA        import-level reachability for OSV hits (built in)
 *
 * The external tools are static analysers: nothing from the repository is
 * executed, built or installed. They run with an argument array (no shell).
 * SecRecon never installs them; a missing tool is skipped with a note. Set
 * SEMGREP_VERSION / TRIVY_VERSION to pin: a different installed version is
 * refused.
 */
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);
const cap = <T,>(xs: T[], n: number, more: (k: number) => T): T[] => (xs.length > n ? [...xs.slice(0, n), more(xs.length - n)] : xs);
const SEV_RANK: Severity[] = ["critical", "high", "medium", "low", "info"];
const worst = (xs: Severity[]): Severity => SEV_RANK.find((s) => xs.includes(s)) ?? "info";
const readSmall = (file: string, max = 1_000_000): string | null => {
  try {
    return statSync(file).size <= max ? readFileSync(file, "utf8") : null;
  } catch {
    return null;
  }
};

async function tool(ctx: AssessCtx, bin: string, pinEnv: string, label: string): Promise<boolean> {
  const v = await ctx.run(bin, ["--version"], { timeoutMs: 30_000 });
  if (!v) {
    ctx.note(`${label} skipped: ${bin} is not installed on this machine`);
    return false;
  }
  const pin = ctx.env[pinEnv];
  if (pin && !v.stdout.includes(pin)) {
    ctx.note(`${label} skipped: installed ${bin} is not the pinned version ${pin}`);
    return false;
  }
  return true;
}
const parse = <T,>(s: string): T | null => {
  try {
    return JSON.parse(s) as T;
  } catch {
    return null;
  }
};

// ---------- SAST (Semgrep)
interface SemgrepOut { results?: { check_id: string; path: string; start?: { line?: number }; extra?: { message?: string; severity?: string; metadata?: { owasp?: string[] | string } } }[] }
const SEMGREP_SEV: Record<string, Severity> = { ERROR: "high", WARNING: "medium", INFO: "low", CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low" };

export function semgrepFindings(assetRef: string, root: string, out: SemgrepOut): Finding[] {
  const byRule = new Map<string, { sev: Severity; msg: string; owasp: string[]; where: Set<string> }>();
  for (const r of out.results ?? []) {
    const sev = SEMGREP_SEV[(r.extra?.severity ?? "").toUpperCase()] ?? "low";
    const raw = r.extra?.metadata?.owasp;
    const owasp = (Array.isArray(raw) ? raw : raw ? [raw] : []).map((o) => /A(\d{2})/.exec(o)?.[0]).filter((x): x is string => !!x);
    const g = byRule.get(r.check_id) ?? { sev, msg: (r.extra?.message ?? "").slice(0, 300), owasp, where: new Set<string>() };
    g.where.add(`${relative(root, r.path) || r.path}:${r.start?.line ?? "?"}`); // set = de-duplicated locations
    byRule.set(r.check_id, g);
  }
  return [...byRule.entries()].map(([rule, g]) => ({
    id: hash(assetRef + "sast" + rule),
    checkId: `appsec.sast.${rule.split(".").pop()!.toLowerCase().replace(/[^a-z0-9_-]/g, "_").slice(0, 60)}`,
    assetKind: "repo" as const,
    assetRef,
    title: `Code issue: ${rule.split(".").pop()} (${g.where.size} place${g.where.size === 1 ? "" : "s"})`,
    description: `${g.msg} Defend: fix the flagged code, then keep this rule in CI so it cannot come back.`,
    severity: g.sev,
    evidence: cap([...g.where], 15, (k) => `…and ${k} more`),
    mapping: { owaspWeb: [...new Set(g.owasp)] },
    confidence: "medium" as const,
  }));
}

// ---------- IaC + containers (Trivy)
interface TrivyOut { Results?: { Target?: string; Misconfigurations?: { ID: string; Title?: string; Severity?: string; Message?: string; CauseMetadata?: { StartLine?: number } }[]; Vulnerabilities?: { VulnerabilityID: string; PkgName?: string; InstalledVersion?: string; Severity?: string; Title?: string }[] }[] }
const trivySev = (s?: string): Severity => (({ CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low" }) as Record<string, Severity>)[(s ?? "").toUpperCase()] ?? "info";

export function trivyConfigFindings(assetRef: string, out: TrivyOut): Finding[] {
  const byId = new Map<string, { title: string; msg: string; sev: Severity; where: Set<string> }>();
  for (const res of out.Results ?? []) {
    for (const m of res.Misconfigurations ?? []) {
      const g = byId.get(m.ID) ?? { title: m.Title ?? m.ID, msg: (m.Message ?? "").slice(0, 300), sev: trivySev(m.Severity), where: new Set<string>() };
      g.where.add(`${res.Target ?? "?"}:${m.CauseMetadata?.StartLine ?? "?"}`);
      byId.set(m.ID, g);
    }
  }
  return [...byId.entries()].map(([id, g]) => ({
    id: hash(assetRef + "iac" + id),
    checkId: `appsec.iac.${id.toLowerCase().replace(/[^a-z0-9_-]/g, "_")}`,
    assetKind: "repo" as const,
    assetRef,
    title: `Infrastructure-as-code misconfiguration: ${g.title}`,
    description: `${g.msg} Defend: fix the template so every environment built from it is correct, and scan IaC in CI.`,
    severity: g.sev,
    evidence: cap([...g.where], 15, (k) => `…and ${k} more`),
    mapping: { owaspWeb: ["A05"] },
    confidence: "high" as const,
  }));
}

export function trivyImageFinding(assetRef: string, image: string, out: TrivyOut): Finding | null {
  const vulns = (out.Results ?? []).flatMap((r) => r.Vulnerabilities ?? []);
  if (!vulns.length) return null;
  const sevs = vulns.map((v) => trivySev(v.Severity));
  vulns.sort((a, b) => SEV_RANK.indexOf(trivySev(a.Severity)) - SEV_RANK.indexOf(trivySev(b.Severity)));
  const lines = [...new Set(vulns.map((v) => `${v.PkgName}@${v.InstalledVersion} — ${v.VulnerabilityID} [${(v.Severity ?? "?").toUpperCase()}]${v.Title ? ` ${v.Title.slice(0, 100)}` : ""}`))];
  return {
    id: hash(assetRef + "image" + image),
    checkId: "appsec.container.cve",
    assetKind: "repo",
    assetRef,
    title: `Container image ${image}: ${lines.length} known vulnerabilities`,
    description: "The base or referenced image ships packages with known vulnerabilities. Defend: move to a patched tag (or a smaller base image), rebuild regularly, and scan images in CI before they are pushed.",
    severity: worst(sevs),
    evidence: cap(lines, 30, (k) => `…and ${k} more`),
    mapping: { owaspWeb: ["A06"], attack: ["T1195.002"], ism: ["ISM-1690", "ISM-1876"] },
    confidence: "high",
    cves: [...new Set(vulns.map((v) => v.VulnerabilityID).filter((v) => v.startsWith("CVE-")))],
  };
}

/** Image references in Dockerfiles and compose files. Strict pattern, so nothing here can be read as a command-line flag. */
const IMAGE = /^[a-z0-9][a-z0-9._/-]{0,200}(:[\w][\w.-]{0,127})?(@sha256:[a-f0-9]{64})?$/;
export function referencedImages(files: { path: string; text: string }[]): string[] {
  const out = new Set<string>();
  for (const { path, text } of files) {
    const name = basename(path).toLowerCase();
    const stages = new Set<string>();
    if (name.startsWith("dockerfile") || name.endsWith(".dockerfile")) {
      for (const m of text.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/gim)) {
        if (m[2]) stages.add(m[2].toLowerCase());
        if (!stages.has(m[1]!.toLowerCase()) && m[1] !== "scratch" && !m[1]!.includes("$")) out.add(m[1]!);
      }
    } else if (/^(docker-)?compose[\w.-]*\.ya?ml$/.test(name)) {
      for (const m of text.matchAll(/^\s*image:\s*["']?([^\s"'#]+)/gim)) if (!m[1]!.includes("$")) out.add(m[1]!);
    }
  }
  return [...out].filter((i) => IMAGE.test(i)).slice(0, 5);
}

// ---------- API (OpenAPI spec review)
const SECRETISH = /(sk-[a-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY)/;
const METHODS = ["get", "put", "post", "delete", "patch", "options", "head"];

export function openApiFindings(assetRef: string, relPath: string, spec: unknown): Finding[] {
  const doc = spec as { openapi?: string; swagger?: string; security?: unknown[]; paths?: Record<string, Record<string, { security?: unknown[]; responses?: Record<string, { headers?: Record<string, unknown> }> }>>; servers?: { url?: string }[] };
  if (!doc || typeof doc !== "object" || (!doc.openapi && !doc.swagger) || !doc.paths) return [];
  const globalAuth = Array.isArray(doc.security) && doc.security.length > 0;
  const open: string[] = [];
  const noLimit: string[] = [];
  let ops = 0;
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const method of METHODS) {
      const op = item?.[method];
      if (!op) continue;
      ops++;
      const sec = op.security;
      // `security: []` on an operation explicitly removes auth.
      if (Array.isArray(sec) ? sec.length === 0 : !globalAuth) open.push(`${method.toUpperCase()} ${path}`);
      const responses = op.responses ?? {};
      const limited = "429" in responses || Object.values(responses).some((r) => Object.keys(r?.headers ?? {}).some((h) => /ratelimit|retry-after/i.test(h)));
      if (!limited) noLimit.push(`${method.toUpperCase()} ${path}`);
    }
  }
  const out: Finding[] = [];
  const mk = (check: string, title: string, description: string, severity: Severity, evidence: string[], owasp: string[]): Finding => ({
    id: hash(assetRef + check + relPath), checkId: `appsec.api.${check}`, assetKind: "repo", assetRef, title, description, severity,
    evidence: [`spec: ${relPath}`, ...cap(evidence, 20, (k) => `…and ${k} more`)], mapping: { owaspWeb: owasp }, confidence: "medium",
  });
  if (open.length) {
    out.push(mk("unauthenticated_operations", `${open.length} of ${ops} API operation(s) declare no authentication`,
      "The API specification lists operations with no security requirement. If the implementation matches the spec, anyone can call them. Defend: set a default `security` requirement for the whole API and opt out only for endpoints that are meant to be public; confirm the implementation enforces it.",
      open.length === ops ? "high" : "medium", open, ["A01", "A07"]));
  }
  const text = JSON.stringify(spec);
  const secret = SECRETISH.exec(text);
  if (secret) {
    out.push(mk("secret_in_spec", "A credential-shaped value appears in the API specification",
      "Examples or defaults in the spec contain what looks like a real credential. Specs are widely shared and often published. Defend: replace it with an obvious placeholder and rotate the credential if it was real.",
      "high", [`value starting ${secret[0].slice(0, 4)}*** (masked)`], ["A02", "A05"]));
  }
  if (ops > 0 && noLimit.length === ops) {
    out.push(mk("no_rate_limit_documented", "No operation documents rate limiting",
      "No operation declares a 429 response or rate-limit headers. That usually means no limit exists, which leaves the API open to brute force and resource exhaustion. Defend: enforce per-client limits at the gateway and document them.",
      "low", [`${ops} operations checked`], ["A04"]));
  }
  const plain = (doc.servers ?? []).map((s) => s.url ?? "").filter((u) => /^http:\/\/(?!localhost|127\.0\.0\.1)/.test(u));
  if (plain.length) {
    out.push(mk("plaintext_server", "The API specification lists a plain-HTTP server", "Clients generated from this spec will send credentials and data unencrypted. Defend: list only https:// servers and redirect or refuse HTTP.", "medium", plain, ["A02"]));
  }
  return out;
}

// ---------- SCA reachability
const SRC = /\.(m?[jt]sx?|cjs|py)$/;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Names of dependencies that some source file actually imports. Import-level only: it cannot tell whether the vulnerable function is called. */
export function importedDeps(files: string[], deps: Dep[]): Set<string> {
  const names = [...new Set(deps.map((d) => d.name))];
  const sources = files.filter((f) => SRC.test(f) && !/(^|\/)(node_modules|dist|build|\.next|vendor)\//.test(f)).slice(0, 4000);
  const found = new Set<string>();
  const texts = sources.map((f) => readSmall(f, 500_000)).filter((t): t is string => !!t);
  const blob = texts.join("\n");
  for (const n of names) {
    const py = n.replace(/-/g, "_");
    const re = new RegExp(`(?:from\\s+|require\\(\\s*|import\\s*\\(\\s*|import\\s+)["']${esc(n)}(?:/[^"']*)?["']|^\\s*(?:import|from)\\s+${esc(py)}\\b`, "m");
    if (re.test(blob)) found.add(n);
  }
  return found;
}

/** Run every AppSec check over a checkout. `files` are absolute paths under `root`. */
export async function appsecFindings(assetRef: string, root: string, files: string[], ctx: AssessCtx): Promise<Finding[]> {
  const findings: Finding[] = [];

  if (await tool(ctx, "semgrep", "SEMGREP_VERSION", `${assetRef}: static code analysis (SAST)`)) {
    const config = ctx.env.SEMGREP_CONFIG || "p/owasp-top-ten";
    const r = await ctx.run("semgrep", ["scan", "--config", config, "--json", "--quiet", "--metrics=off", "--timeout", "60", "--max-target-bytes", "1000000", root], { timeoutMs: 900_000 });
    const out = r && parse<SemgrepOut>(r.stdout);
    if (out) findings.push(...semgrepFindings(assetRef, root, out));
    else ctx.note(`${assetRef}: semgrep produced no readable report`);
  }

  const texts = files
    .filter((f) => /(^|\/)(dockerfile[\w.-]*|[\w.-]*\.dockerfile|(docker-)?compose[\w.-]*\.ya?ml)$/i.test(f))
    .map((f) => ({ path: f, text: readSmall(f) ?? "" }));
  if (await tool(ctx, "trivy", "TRIVY_VERSION", `${assetRef}: IaC and container scanning`)) {
    const cfg = await ctx.run("trivy", ["config", "--format", "json", "--quiet", root], { timeoutMs: 600_000 });
    const cfgOut = cfg && parse<TrivyOut>(cfg.stdout);
    if (cfgOut) findings.push(...trivyConfigFindings(assetRef, { Results: (cfgOut.Results ?? []).map((x) => ({ ...x, Target: x.Target })) }));
    for (const image of referencedImages(texts)) {
      const img = await ctx.run("trivy", ["image", "--format", "json", "--quiet", "--scanners", "vuln", "--", image], { timeoutMs: 600_000 });
      const imgOut = img && parse<TrivyOut>(img.stdout);
      const f = imgOut && trivyImageFinding(assetRef, image, imgOut);
      if (f) findings.push(f);
      else if (!imgOut) ctx.note(`${assetRef}: could not scan image ${image}`);
    }
  }

  for (const f of files.filter((p) => /(openapi|swagger)[\w.-]*\.(json|ya?ml)$/i.test(p)).slice(0, 10)) {
    const text = readSmall(f, 5_000_000);
    if (!text) continue;
    try {
      findings.push(...openApiFindings(assetRef, relative(root, f), f.endsWith(".json") ? JSON.parse(text) : parseYaml(text)));
    } catch {
      ctx.note(`${assetRef}: could not parse API spec ${relative(root, f)}`);
    }
  }
  return findings;
}
