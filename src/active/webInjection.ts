import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { activeFinding } from "./findings";
import { evaluateActiveGate } from "./gate";
import { ScopedHttp } from "./http";
import { ActiveStopError, BudgetExceededError, RedirectBlockedError, RunBudget, ScopeViolationError, budgetForRun } from "./budget";
import type { ActiveCheckId, ActiveGateResult, ActiveRunContext } from "./types";

/**
 * Bounded web-injection probes: SQLi, XSS, SSTI, command injection and path
 * traversal. Every probe is non-destructive and fixture-oriented:
 *   - a unique canary is sent;
 *   - success is a fixture-owned marker (a seeded row, an arithmetic result, a
 *     synthetic echo, or the contents of a marker file), never extraction of
 *     real data, persistence, a shell, or a working exploit;
 *   - the baseline request is compared so a page that reflects everything
 *     blindly is not reported;
 *   - two requests per check, counted against the hard request cap.
 * It cannot run unless the active gate passes (labOnly + loopback + recorded
 * authorization + per-run confirmation + allowlist + check allowlist).
 */

type ActiveAsset = Extract<Asset, { kind: "surface" }>;
type ActiveEndpoint = NonNullable<ActiveAsset["active"]>["endpoints"][number];
type WebCheck = ActiveEndpoint["checks"][number];

const CHECK_IDS: Record<WebCheck, ActiveCheckId> = {
  sqli: "web.sqli.canary",
  xss: "web.xss.reflection",
  ssti: "web.ssti.canary",
  cmdi: "web.cmdi.canary",
  traversal: "web.path_traversal.canary",
};

interface Payload {
  value: string;
  marker: string;
  secondMarker?: string;
  extra?: Record<string, string>;
}

function payloadFor(check: WebCheck, canary: string): Payload {
  switch (check) {
    case "sqli":
      return { value: `${canary}' OR '1'='1 -- `, marker: `SECRECON-SQLI:${canary}` };
    case "xss": {
      const exact = `<script>/*${canary}*/</script>`;
      return { value: exact, marker: exact };
    }
    case "ssti":
      return { value: `{{7*7}}${canary}`, marker: `49${canary}` };
    case "cmdi":
      return { value: `; echo SECRECON-CMDI:${canary}`, marker: `SECRECON-CMDI:${canary}` };
    case "traversal":
      return {
        value: "../../../../fixtures/secrecon-canary.txt",
        marker: "SECRECON-TRAVERSAL-MARKER-5d2c",
        secondMarker: `SECRECON-TRAVERSAL:${canary}`,
        extra: { sr: canary },
      };
  }
}

function requestFor(endpoint: ActiveEndpoint, value: string, extra: Record<string, string> = {}): { path: string; init: RequestInit } {
  if (endpoint.location === "query") {
    const u = new URL(endpoint.path, "http://active.invalid");
    u.searchParams.set(endpoint.param, value);
    for (const [k, v] of Object.entries(extra)) u.searchParams.set(k, v);
    return { path: `${u.pathname}${u.search}`, init: { method: "GET" } };
  }
  if (endpoint.location === "form") {
    return {
      path: endpoint.path,
      init: {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ [endpoint.param]: value, ...extra }).toString(),
      },
    };
  }
  return {
    path: endpoint.path,
    init: {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ [endpoint.param]: value, ...extra }),
    },
  };
}

const COPY: Record<WebCheck, { description: string; impact: string; remediation: string }> = {
  sqli: {
    description:
      "A bounded boolean-tautology canary in the parameter reached the database query and returned a fixture-owned marker row. The canary only read a seeded row; no real data was extracted and nothing was changed.",
    impact:
      "If this is representative, an attacker could read or modify data the query can reach, including records belonging to other users.",
    remediation:
      "Use parameterised queries or ORM bindings for every value, give the database account least privilege, validate input types, and add a WAF as defence in depth (not as the primary fix).",
  },
  xss: {
    description:
      "A markup canary was reflected verbatim in the HTML response while the baseline value was escaped. The canary does not execute on the server and no script was run.",
    impact: "In a browser this reflection can execute attacker script in a victim's session, enabling session theft, CSRF and content spoofing.",
    remediation:
      "Apply contextual output encoding at the sink, use a strict Content-Security-Policy, sanitise rich text with an allow-list, and never insert untrusted input with innerHTML.",
  },
  ssti: {
    description:
      "An arithmetic template canary ({{7*7}}) was evaluated by the server and returned 49 with the canary. The probe evaluates only a constant expression.",
    impact:
      "Many template engines allow object access and command execution from user-controlled template source; this can become remote code execution.",
    remediation:
      "Never build a template from user input. Pass user values as data to a fixed template, run the engine in a restricted sandbox, and keep the engine patched.",
  },
  cmdi: {
    description:
      "A synthetic echo marker appended to the parameter appeared in the response, so the input is concatenated into a shell command. The fixture simulates the shell and executes nothing.",
    impact: "Command injection typically gives the attacker the web process's privileges, and from there data access and lateral movement.",
    remediation:
      "Avoid shell invocation; use an argument-array API (execFile/spawn) with a fixed program, allow-list arguments, drop privileges, and isolate the service.",
  },
  traversal: {
    description:
      "A bounded traversal canary caused the response to include the contents of a fixture-owned marker file outside the intended directory. Only the fixture marker was read.",
    impact: "Path traversal can disclose configuration, credentials and other files the web process can read.",
    remediation:
      "Canonicalise the resolved path and require it to stay under a fixed base directory, use opaque IDs instead of filenames, and run with the least filesystem privilege.",
  },
};

async function probe(
  client: ScopedHttp,
  endpoint: ActiveEndpoint,
  check: WebCheck,
  gate: Extract<ActiveGateResult, { allowed: true }>,
  run: ActiveRunContext,
): Promise<Finding | null> {
  const canary = `sr-${run.runId.replace(/-/g, "").slice(0, 8)}-${check}`;
  const baselineReq = requestFor(endpoint, endpoint.safeValue);
  const baseline = await client.request(baselineReq.path, baselineReq.init);
  const payload = payloadFor(check, canary);
  const probeReq = requestFor(endpoint, payload.value, payload.extra);
  const injected = await client.request(probeReq.path, probeReq.init);

  if (injected.status < 200 || injected.status >= 300 || injected.truncated || baseline.truncated) return null;
  // Reflected markup in JSON/text is not evidence of browser-executable HTML.
  if (check === "xss" && !/^(text\/html|application\/xhtml\+xml)(?:;|$)/i.test(injected.headers.get("content-type") ?? "")) return null;

  const present = (body: string) => body.includes(payload.marker) && (!payload.secondMarker || body.includes(payload.secondMarker));
  // If the baseline already contains the marker, the fixture is not a valid
  // signal for this check (or the value is static); do not report.
  if (present(baseline.body) || !present(injected.body)) {
    run.audit("active_probe", { runId: run.runId, checkId: gate.gate.checkId, target: endpoint.path, detected: false });
    return null;
  }

  run.audit("active_probe", { runId: run.runId, checkId: gate.gate.checkId, target: endpoint.path, detected: true });
  const copy = COPY[check];
  return activeFinding({
    gate: gate.gate,
    ctx: run,
    checkId: CHECK_IDS[check],
    target: `${client.baseUrl}${endpoint.path}`,
    description: copy.description,
    evidence: [
      `${endpoint.method} ${endpoint.path} (${endpoint.location} parameter "${endpoint.param}")`,
      `baseline: HTTP ${baseline.status}, ${Buffer.byteLength(baseline.body, "utf8")} bytes, marker absent`,
      `canary: ${canary} matched the fixture-owned marker; no data was extracted`,
      `probe: HTTP ${injected.status}, ${Buffer.byteLength(injected.body, "utf8")} bytes${injected.truncated ? " (truncated)" : ""}`,
    ],
    impact: copy.impact,
    remediation: copy.remediation,
    confidence: check === "xss" ? "medium" : "high",
  });
}

export async function webInjectionFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const endpoints = asset.active?.endpoints ?? [];
  if (!endpoints.length) return [];

  const findings: Finding[] = [];
  const noted = new Set<string>();
  let budget: RunBudget | undefined;

  outer: for (const endpoint of endpoints) {
    for (const check of endpoint.checks) {
      const checkId = CHECK_IDS[check];
      const result = evaluateActiveGate(asset, scope, checkId, run.grant);
      if (!result.allowed) {
        if (!noted.has(result.reason)) {
          noted.add(result.reason);
          ctx.note(`active web checks skipped: ${result.reason}`);
        }
        continue;
      }
      budget ??= budgetForRun(result.gate.budget, run);
      const client = new ScopedHttp({ asset, scope, ctx, gate: result.gate, budget, run });
      try {
        const finding = await probe(client, endpoint, check, result, run);
        if (finding) findings.push(finding);
      } catch (e) {
        if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
          ctx.note(`active web checks stopped: ${e.message}`);
          break outer;
        }
        if (e instanceof RedirectBlockedError || e instanceof ScopeViolationError) {
          ctx.note(`active web probe refused: ${e.message}`);
          continue;
        }
        ctx.note(`active web probe failed: ${(e as Error).message}`);
      }
    }
  }
  return findings;
}
