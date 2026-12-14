import { readFileSync, realpathSync } from "node:fs";
import { resolve, sep } from "node:path";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding, Severity } from "../types";
import { activeFinding } from "../active/findings";
import { evaluateActiveGate } from "../active/gate";
import { redact } from "../active/redact";
import type { ActiveRunContext } from "../active/types";
import { ACTIVE_CHECK_METADATA } from "../active/types";

/**
 * Local mock adapter retained for deterministic fixture tests.
 * The user identified https://github.com/KeygraphHQ/shannon on 2026-12-14.
 * Real SARIF report imports are implemented separately in shannonReport.ts.
 * This module still never installs or launches Shannon.
 */
export const SHANNON_PROJECT_NOTE =
  "Shannon is KeygraphHQ/shannon. This adapter is a local mock, not a real framework run. " +
  "Use npm run import:shannon for real SARIF reports; automatic exploitation is not implemented.";

export interface ShannonMockFinding {
  id: string;
  title: string;
  severity: Severity;
  target: string;
  evidence: string[];
  cve?: string[];
}

export interface ShannonInvocation {
  mode: "mock";
  adapter: "shannon-mock";
  version: string;
  scopeId: string;
  authorizationId: string;
  runId: string;
  /** The lab target the adapter is allowed to describe. */
  target: string;
}

const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

function targetsRoot(): string {
  return resolve(process.cwd(), "targets");
}

/**
 * Only fixtures inside `targets/` are allowed. The adapter must never read an
 * arbitrary path from a manifest.
 */
export function resolveMockFixture(fixture: string): string {
  const root = targetsRoot();
  // Paths are written relative to the project ("targets/x.json"). Anything else is refused up front,
  // and the read below is scoped to targets/ so the build traces only that folder.
  const rel = fixture.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!rel.startsWith("targets/")) {
    throw new Error("Shannon mock fixture must live under targets/ (refusing an arbitrary path)");
  }
  let resolved: string;
  try {
    resolved = realpathSync(resolve(process.cwd(), "targets", rel.slice("targets/".length)));
  } catch {
    throw new Error(`Shannon mock fixture not found: ${fixture}`);
  }
  if (resolved !== root && !resolved.startsWith(root + sep)) {
    throw new Error("Shannon mock fixture must live under targets/ (refusing an arbitrary path)");
  }
  return resolved;
}

export function loadShannonMockFindings(fixture: string, max: number): ShannonMockFinding[] {
  const path = resolveMockFixture(fixture);
  const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
  if (!Array.isArray(raw)) throw new Error("Shannon mock fixture must be a JSON array");
  const out: ShannonMockFinding[] = [];
  for (const item of raw.slice(0, Math.max(1, Math.min(max, 20)))) {
    if (!item || typeof item !== "object") continue;
    const r = item as Record<string, unknown>;
    if (typeof r.id !== "string" || typeof r.title !== "string" || typeof r.target !== "string") continue;
    const severity = SEVERITIES.includes(r.severity as Severity) ? (r.severity as Severity) : "medium";
    const evidence = Array.isArray(r.evidence)
      ? r.evidence.filter((e): e is string => typeof e === "string").slice(0, 10).map(redact)
      : [];
    const cve = Array.isArray(r.cve)
      ? r.cve.filter((c): c is string => typeof c === "string" && /^CVE-\d{4}-\d{4,}$/i.test(c)).slice(0, 20)
      : [];
    out.push({ id: r.id.slice(0, 80), title: r.title.slice(0, 200), severity, target: r.target.slice(0, 200), evidence, cve });
  }
  return out;
}

/**
 * Scope/authorization check at the framework boundary. A real adapter would be
 * handed this object and must call it before any invocation.
 */
export function assertShannonInvocationAllowed(invocation: ShannonInvocation, scope: LoadedScope): void {
  if (invocation.mode !== "mock" || invocation.adapter !== "shannon-mock") throw new Error("only the local mock adapter is implemented");
  if (invocation.scopeId !== scope.manifest.scopeId) throw new Error("Shannon invocation names another scope");
  const asset = scope.assertInScope(invocation.target);
  if (!asset.labOnly) throw new Error("Shannon invocation refused: the target is not labOnly");
  const policy = scope.manifest.policy.activeTesting;
  if (!policy?.enabled) throw new Error("Shannon invocation refused: active testing is disabled");
  if (!policy.authorization || policy.authorization.id !== invocation.authorizationId) {
    throw new Error("Shannon invocation refused: the authorisation id does not match");
  }
  if (!policy.checks.some((c) => c === "*" || c === "integration.shannon.mock" || c === "integration.*")) {
    throw new Error("Shannon invocation refused: the check is not on the active-check allowlist");
  }
}

export async function shannonMockFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const cfg = asset.active?.framework;
  if (!cfg) return [];
  if (cfg.adapter !== "shannon-mock") {
    ctx.note(`Shannon adapter ${cfg.adapter} is not implemented; only the local mock is available`);
    return [];
  }

  const gate = evaluateActiveGate(asset, scope, "integration.shannon.mock", run.grant);
  if (!gate.allowed) {
    ctx.note(`Shannon mock skipped: ${gate.reason}`);
    return [];
  }

  const invocation: ShannonInvocation = {
    mode: "mock",
    adapter: "shannon-mock",
    version: "1.0.0",
    scopeId: scope.manifest.scopeId,
    authorizationId: gate.gate.authorization.id,
    runId: run.runId,
    target: asset.value,
  };
  try {
    assertShannonInvocationAllowed(invocation, scope);
  } catch (e) {
    ctx.note(`Shannon mock refused: ${(e as Error).message}`);
    return [];
  }

  let mock: ShannonMockFinding[];
  try {
    mock = loadShannonMockFindings(cfg.fixture, Math.min(cfg.maxFindings, gate.gate.budget.maxRequests));
  } catch (e) {
    ctx.note(`Shannon mock skipped: ${(e as Error).message}`);
    return [];
  }

  run.audit("active_framework", {
    runId: run.runId,
    adapter: "shannon-mock",
    version: invocation.version,
    target: asset.value,
    findings: mock.length,
    note: SHANNON_PROJECT_NOTE,
  });

  return mock.map((m) =>
    activeFinding({
      gate: gate.gate,
      ctx: run,
      checkId: "integration.shannon.mock",
      target: `${asset.value}${m.target}`,
      title: `[mock] ${m.title}`,
      description:
        `Local mock adapter output for ${m.target}. ${SHANNON_PROJECT_NOTE} No external framework was installed, invoked or contacted.`,
      evidence: [...m.evidence, "adapter: shannon-mock@1.0.0 (mock; no binary executed)", `mock finding id: ${m.id}`],
      impact:
        "This is a contract demonstration, not a real exploit result. Treat it as a placeholder until a reviewed, pinned adapter is approved.",
      remediation:
        "Do not act on mock findings as if they were real. If a real adapter is approved, keep it behind the same gate, allowlist and budget.",
      confidence: "low",
      severity: m.severity,
      cves: m.cve,
    }),
  );
}
