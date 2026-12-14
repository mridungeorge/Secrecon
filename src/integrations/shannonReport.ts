/**
 * Offline import of KeygraphHQ/shannon SARIF 2.1.0. No tool execution, network
 * access, raw messages, replay payloads, cookies or credentials are retained.
 */
import { createHash } from "node:crypto";
import type { LoadedScope } from "../authorization/loadScope";
import type { Finding, Severity } from "../types";
import { isLoopbackHost, pathAllowed } from "../active/gate";

export const SHANNON_REPORT_MAX_BYTES = 5 * 1024 * 1024;
const MAX_RESULTS = 500;
const RULES: Record<string, { label: string; remediation: string }> = {
  "shannon/injection": { label: "Injection", remediation: "Separate data from interpreter syntax; use parameterized APIs and validate at the trust boundary." },
  "shannon/xss": { label: "Cross-site scripting", remediation: "Apply contextual output encoding, sanitize rich text and restrict script execution with CSP." },
  "shannon/auth": { label: "Authentication", remediation: "Review server-side credential verification, session lifecycle and authentication rate limits." },
  "shannon/authz": { label: "Authorization", remediation: "Enforce server-side role and object ownership checks on every request; deny by default." },
  "shannon/ssrf": { label: "Server-side request forgery", remediation: "Allowlist outbound destinations and validate resolved addresses and every redirect." },
  "shannon/miscellaneous": { label: "Other security finding", remediation: "Review the original report and add a regression test for the affected trust boundary." },
};
const digest = (value: string) => createHash("sha256").update(value).digest("hex");
const record = (v: unknown): Record<string, unknown> => v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};

function httpUrl(value: unknown): URL {
  if (typeof value !== "string") throw new Error("Expected an explicit HTTP(S) URL");
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Only HTTP(S) URLs without userinfo are accepted");
  return url;
}

function origin(value: string): URL {
  const url = httpUrl(value);
  if (url.pathname !== "/" || url.search || url.hash) throw new Error("Target and report-origin must name an origin, without a path/query/fragment");
  return url;
}

export interface ShannonReportImport {
  source: "KeygraphHQ/shannon";
  reportSha256: string;
  scopeId: string;
  target: string;
  /** Explicit Docker-origin mapping, supplied by the operator, never inferred. */
  reportOrigin: string;
  independentlyVerified: false;
  assessmentCompleteness: "not-established" | "reported-failure";
  findings: Finding[];
  skipped: { unconfirmed: number; unsupported: number; outOfScope: number; duplicate: number };
}

export function importShannonSarif(raw: string, scope: LoadedScope, target: string, reportOrigin?: string): ShannonReportImport {
  if (Buffer.byteLength(raw, "utf8") > SHANNON_REPORT_MAX_BYTES) throw new Error("Shannon report exceeds the 5 MiB import cap");
  const destination = origin(target);
  if (!isLoopbackHost(destination.hostname)) throw new Error("Shannon report imports require a loopback lab target");
  const asset = scope.assertInScope(destination.href);
  if (asset.kind !== "surface" || !asset.labOnly) throw new Error("Shannon report imports require an in-scope labOnly surface asset");
  // The general scope matcher compares hosts; require the exact configured
  // origin here so a report cannot silently change a port or protocol.
  const declared = scope.manifest.assets.some((a) => {
    if (a.kind !== "surface" || !a.labOnly) return false;
    try { return httpUrl(a.value).origin === destination.origin; } catch { return false; }
  });
  if (!declared) throw new Error("The exact target origin must appear in the lab manifest");
  const source = reportOrigin ? origin(reportOrigin) : destination;
  const document = record(JSON.parse(raw));
  if (document.version !== "2.1.0" || !Array.isArray(document.runs) || !document.runs.length || document.runs.length > 20) {
    throw new Error("Expected a SARIF 2.1.0 log with 1-20 runs");
  }
  const output: ShannonReportImport = {
    source: "KeygraphHQ/shannon", reportSha256: digest(raw), scopeId: scope.manifest.scopeId,
    target: destination.origin, reportOrigin: source.origin, independentlyVerified: false,
    assessmentCompleteness: "not-established", findings: [],
    skipped: { unconfirmed: 0, unsupported: 0, outOfScope: 0, duplicate: 0 },
  };
  let total = 0;
  const seen = new Set<string>();
  for (const input of document.runs) {
    const run = record(input);
    const driver = record(record(run.tool).driver);
    if (driver.name !== "Shannon") throw new Error("Only Shannon SARIF runs are supported");
    if (!Array.isArray(run.results)) throw new Error("A Shannon run must contain a results array");
    if (httpUrl(record(run.properties).target).origin !== source.origin) throw new Error("Report target does not match the declared report origin");
    if (Array.isArray(run.invocations) && run.invocations.some((v) => record(v).executionSuccessful === false)) {
      output.assessmentCompleteness = "reported-failure";
    }
    total += run.results.length;
    if (total > MAX_RESULTS) throw new Error("Shannon report exceeds the 500-result import cap");
    for (const inputResult of run.results) {
      const result = record(inputResult);
      const ruleId = typeof result.ruleId === "string" ? result.ruleId : "";
      const rule = Object.hasOwn(RULES, ruleId) ? RULES[ruleId] : undefined;
      if (!rule) { output.skipped.unsupported++; continue; }
      const properties = record(result.properties);
      if (properties.status !== "exploited") { output.skipped.unconfirmed++; continue; }
      let endpoint: URL;
      try {
        endpoint = httpUrl(record(result.webRequest).target);
        if (endpoint.origin !== source.origin) throw new Error("Out of scope");
        const path = endpoint.pathname;
        endpoint = new URL(destination);
        endpoint.pathname = path;
        scope.assertInScope(endpoint.href);
        const allowlist = scope.manifest.policy.activeTesting?.allowlist;
        if (allowlist?.length && !allowlist.some((entry) => entry.host === destination.hostname && pathAllowed(entry.paths, endpoint.pathname))) {
          throw new Error("Path outside allowlist");
        }
      } catch {
        output.skipped.outOfScope++;
        continue;
      }
      // Keep a fingerprint rather than report-controlled identity or text.
      const key = digest(JSON.stringify([destination.origin, ruleId, endpoint.pathname, properties.findingId ?? record(result.message).text]));
      if (seen.has(key)) { output.skipped.duplicate++; continue; }
      seen.add(key);
      const severity: Severity = result.level === "error" ? "high" : result.level === "warning" ? "medium" : "low";
      output.findings.push({
        id: key.slice(0, 24), checkId: ruleId.replace("/", ".external."),
        assetKind: "surface", assetRef: asset.value,
        title: `[external report] Shannon: ${rule.label}`,
        description: "The supplied Shannon report claims successful exploitation. SecRecon imported the claim without executing or independently verifying it. Review the original report before acting.",
        severity, confidence: "low", mapping: {},
        // Do not retain report-controlled path text: it can contain payloads,
        // credential-like path segments or PII. Bind via a fingerprint instead.
        target: destination.origin,
        evidence: [
          `source: KeygraphHQ/shannon; SARIF 2.1.0; rule: ${ruleId}`,
          `report SHA-256: ${output.reportSha256}`,
          `finding fingerprint: ${key}`,
          `endpoint path SHA-256: ${digest(endpoint.pathname)}`,
          "external status: exploited (report claim only; not independently verified)",
        ],
        impact: "External report claim requiring human review; importing it does not prove impact or establish assessment completeness.",
        remediation: rule.remediation,
        checkVersion: "1.0.0",
        validation: { mode: "passive", adapter: "keygraph-shannon-sarif-import", version: "1.0.0" },
      });
    }
  }
  return output;
}
