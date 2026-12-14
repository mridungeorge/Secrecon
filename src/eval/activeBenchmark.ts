/**
 * Local integration benchmark: real HTTP against vulnerable and hardened
 * fixtures. Scores these fixtures only, never general scanner accuracy.
 */
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { parse } from "yaml";
import { buildServer } from "../../targets/vulnerable-web/src/server";
import { parseScope } from "../authorization/loadScope";
import type { ScopeManifest } from "../authorization/scope.schema";
import { defaultCtx } from "../assessors/context";
import { grantForScope } from "../active/gate";
import { EmergencyStop } from "../active/budget";
import { webInjectionFindings } from "../active/webInjection";
import { authzFindings } from "../active/authz";

const EXPECTED = {
  "web.sqli.canary": 1,
  "web.xss.reflection": 1,
  "web.ssti.canary": 1,
  "web.cmdi.canary": 1,
  "web.path_traversal.canary": 1,
  "authz.idor.cross_identity": 2,
  "authz.auth_bypass.identity": 1,
} as const;

export interface ActiveBenchmarkRow {
  fixture: "vulnerable" | "hardened";
  input: "query" | "form" | "json";
  checkId: string;
  expected: number;
  observed: number;
  passed: boolean;
}

export async function runActiveBenchmark(): Promise<{ passed: boolean; rows: ActiveBenchmarkRow[] }> {
  const rows: ActiveBenchmarkRow[] = [];
  for (const hardened of [false, true]) {
    for (const input of ["query", "form", "json"] as const) {
    const server = buildServer({ hardened });
    server.listen(0, "127.0.0.1");
    try {
      await once(server, "listening");
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("Missing fixture address");
      const raw = parse(readFileSync("authorization/scope.active-lab.yaml", "utf8")) as ScopeManifest;
      const asset = raw.assets[0];
      const policy = raw.policy.activeTesting;
      if (!asset || asset.kind !== "surface" || !asset.active || !policy) throw new Error("Missing lab configuration");
      asset.value = `http://127.0.0.1:${address.port}`;
      for (const endpoint of asset.active.endpoints) {
        endpoint.location = input;
        endpoint.method = input === "query" ? "GET" : "POST";
      }
      // This harness never invokes credential, CVE, PoC or framework modules.
      policy.checks = ["web.*", "authz.*"];
      policy.budget.requestsPerSecond = 20;
      const scope = parseScope(raw);
      const scopedAsset = scope.manifest.assets[0]!;
      const grant = grantForScope(scope.manifest, "Lab Operator", policy.authorization!.id);
      if (!grant) throw new Error("Unable to create lab grant");
      const runId = randomUUID();
      const run = {
        grant, runId,
        stop: new EmergencyStop({ runId, checkEnv: false, checkFile: false }),
        audit: () => {},
      };
      const ctx = defaultCtx({
        env: {
          SECRECON_LAB_TOKEN_ALICE: "lab-token-alice",
          SECRECON_LAB_TOKEN_BOB: "lab-token-bob",
        },
        active: run,
        // Any external resolution would indicate a benchmark bug.
        resolve: async () => { throw new Error("External DNS forbidden in lab benchmark"); },
      });
      const findings = [
        ...await webInjectionFindings(scopedAsset, scope, ctx, run),
        ...await authzFindings(scopedAsset, scope, ctx, run),
      ];
      const ids = new Set([...Object.keys(EXPECTED), ...findings.map((f) => f.checkId)]);
      for (const checkId of ids) {
        const expected = hardened ? 0 : (EXPECTED[checkId as keyof typeof EXPECTED] ?? 0);
        const observed = findings.filter((f) => f.checkId === checkId).length;
        rows.push({ fixture: hardened ? "hardened" : "vulnerable", input, checkId, expected, observed, passed: expected === observed });
      }
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    }
  }
  }
  return { passed: rows.every((r) => r.passed), rows };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runActiveBenchmark().then((result) => {
    console.table(result.rows);
    console.log(result.passed ? "PASS: vulnerable detections and hardened negative controls match." : "FAIL: fixture results do not match.");
    console.log("Fixture-specific results only; no claim of real-target accuracy. No external targets or framework mocks.");
    process.exitCode = result.passed ? 0 : 1;
  }).catch((err) => { console.error(err); process.exitCode = 1; });
}
