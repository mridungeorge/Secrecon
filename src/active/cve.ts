import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { activeFinding } from "./findings";
import { evaluateActiveGate } from "./gate";
import { ScopedHttp } from "./http";
import { ActiveStopError, BudgetExceededError, RedirectBlockedError, ScopeViolationError, budgetForRun } from "./budget";
import { ACTIVE_CHECK_METADATA, type ActiveRunContext } from "./types";

/**
 * Network/CVE validation, split into two explicit adapters:
 *
 *   passive identification  — read version metadata from the local fixture and
 *                             report a known-vulnerable component. No exploit
 *                             request, no payload; confidence is deliberately
 *                             limited because a version string is not proof.
 *   active validation       — a benign, fixture-owned "version token" check
 *                             confirming the identified component is the one
 *                             the fixture reports. It does not exploit, shell,
 *                             brute force or change state.
 *
 * Both carry versioned check metadata (`checkVersion`, adapter version and
 * validation mode) so a result is reproducible. Active validation is only
 * attempted when the scope's check allowlist includes it; passive runs alone
 * otherwise.
 */

interface CveFixture {
  product?: unknown;
  version?: unknown;
  cves?: unknown;
  fixedIn?: unknown;
}

function cvesOf(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === "string" && /^CVE-\d{4}-\d{4,}$/i.test(v)).slice(0, 20) : [];
}

export async function cveValidationFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const cfg = asset.active?.cve;
  if (!cfg) return [];

  const passiveGate = evaluateActiveGate(asset, scope, "network.cve.passive", run.grant);
  if (!passiveGate.allowed) {
    ctx.note(`active CVE checks skipped: ${passiveGate.reason}`);
    return [];
  }
  const budget = budgetForRun(passiveGate.gate.budget, run);
  const client = new ScopedHttp({ asset, scope, ctx, gate: passiveGate.gate, budget, run });
  const findings: Finding[] = [];

  try {
    // ---- passive identification -------------------------------------------------
    const res = await client.request(cfg.identifyPath, { method: "GET" });
    let body: CveFixture;
    try {
      body = JSON.parse(res.body) as CveFixture;
    } catch {
      ctx.note("active CVE checks skipped: fixture did not return JSON");
      return [];
    }
    const product = typeof body.product === "string" ? body.product.slice(0, 80) : "";
    const version = typeof body.version === "string" ? body.version.slice(0, 40) : "";
    const cves = cvesOf(body.cves);
    if (!product || !version || !cves.length) {
      ctx.note("active CVE checks: fixture reported no known-vulnerable component");
      return [];
    }
    const fixedIn = typeof body.fixedIn === "string" ? body.fixedIn.slice(0, 40) : "";

    findings.push(
      activeFinding({
        gate: passiveGate.gate,
        ctx: run,
        checkId: "network.cve.passive",
        target: `${client.baseUrl}${cfg.identifyPath}`,
        title: `${product} ${version}: fixture reports ${cves.length} advisory ID(s) (unverified metadata)`,
        description:
          `The fixture reports ${product} ${version} and advisory IDs. Applicability has not been independently checked; no exploit, payload or malformed request was sent. ` +
          "A version string is not proof of exploitability, so the finding is low/medium confidence until validated.",
        evidence: [
          `product: ${product} ${version}`,
          `advisory ids: ${cves.join(", ")}`,
          `fixed in: ${fixedIn || "not reported"}`,
          `adapter: ${ACTIVE_CHECK_METADATA["network.cve.passive"].adapter}@${ACTIVE_CHECK_METADATA["network.cve.passive"].version} (passive)`,
          "no exploit was executed; no data was extracted",
        ],
        impact:
          "A component with known vulnerabilities expands the attack surface. Whether each CVE applies depends on configuration, back-ports and reachability.",
        remediation:
          `Update ${product} to ${fixedIn || "a supported fixed version"}, verify the installed package patch level, and remove version disclosure where possible.`,
        confidence: "low",
        severity: "medium",
        cves,
      }),
    );

    // ---- active validation (benign, fixture-owned token) ------------------------
    const activeGate = evaluateActiveGate(asset, scope, "network.cve.active_validation", run.grant);
    if (!activeGate.allowed) {
      ctx.note(`active CVE validation not authorised: ${activeGate.reason}; passive identification only`);
      return findings;
    }
    const activeClient = new ScopedHttp({ asset, scope, ctx, gate: activeGate.gate, budget, run });
    const canary = `sr-${run.runId.replace(/-/g, "").slice(0, 8)}-cve`;
    const validate = await activeClient.request(cfg.validatePath, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ check: "version-token", version, canary }),
    });
    let validated: { validated?: unknown; marker?: unknown; advisory?: unknown } = {};
    try {
      validated = JSON.parse(validate.body) as typeof validated;
    } catch {
      /* no readable validation response */
    }
    const marker = `SECRECON-CVE-VALIDATED:${canary}`;
    if (validate.status === 200 && !validate.truncated && validated.validated === true &&
        typeof validated.marker === "string" && validated.marker === marker &&
        typeof validated.advisory === "string" && cves.includes(validated.advisory)) {
      const advisory = typeof validated.advisory === "string" && /^CVE-\d{4}-\d{4,}$/i.test(validated.advisory) ? validated.advisory : cves[0];
      findings.push(
        activeFinding({
          gate: activeGate.gate,
          ctx: run,
          checkId: "network.cve.active_validation",
          target: `${activeClient.baseUrl}${cfg.validatePath}`,
          title: `${product} ${version}: fixture protocol confirmed; exploitability not tested`,
          description:
            `${product} ${version} was confirmed by the fixture's non-exploit validation endpoint. The adapter sent a version token and received a synthetic marker; it did not send an exploit, malformed payload, shell command or authentication attempt.`,
          evidence: [
            `validated ${product} ${version} against advisory ${advisory}`,
            `canary ${canary} matched the fixture-owned validation marker`,
            `adapter: ${ACTIVE_CHECK_METADATA["network.cve.active_validation"].adapter}@${ACTIVE_CHECK_METADATA["network.cve.active_validation"].version} (active)`,
            "no arbitrary exploit code was executed",
          ],
          impact:
            "Only the fixture validation protocol is reachable. This does not establish that any CVE applies, that a patch is missing, or that exploitation is possible.",
          remediation: `Patch ${product} to ${fixedIn || "the vendor's fixed release"}, restart the service, and re-run the passive and active checks.`,
          confidence: "low",
          severity: "info",
          cves: advisory ? [advisory, ...cves.filter((c) => c !== advisory)] : cves,
        }),
      );
    } else {
      ctx.note("active CVE validation did not return the fixture marker; passive identification only");
    }
  } catch (e) {
    if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
      ctx.note(`active CVE checks stopped: ${e.message}`);
    } else if (e instanceof RedirectBlockedError || e instanceof ScopeViolationError) {
      ctx.note(`active CVE check refused: ${e.message}`);
    } else {
      ctx.note(`active CVE check failed: ${(e as Error).message}`);
    }
  }
  return findings;
}
