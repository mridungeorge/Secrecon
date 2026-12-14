/**
 * Active-testing demo (lab-only).
 *
 * Runs the opt-in active-testing layer against the bundled loopback web
 * fixture, then prints the structured findings. It is deliberately explicit
 * about every safety property so a reviewer can see the controls doing work:
 *
 *   - active testing is enabled in the scope AND a per-run grant is supplied;
 *   - the target is labOnly + loopback;
 *   - credentials come from synthetic env vars set below, never the manifest;
 *   - the fixture is the only thing contacted (no external network).
 *
 * Run: npm run demo:active
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";
import { runEngagement } from "../orchestrator";
import { ensureFixtures } from "../../lib/target";
import { parseScope } from "../authorization/loadScope";
import { grantForScope, confirmationPhrase } from "../active/gate";
import type { ScopeManifest } from "../authorization/scope.schema";

const SCOPE = "authorization/scope.active-lab.yaml";

/** Synthetic lab values. These are fixture tokens, not real credentials. */
function syntheticEnv(): void {
  const defaults: Record<string, string> = {
    SECRECON_LAB_TOKEN_ALICE: "lab-token-alice",
    SECRECON_LAB_TOKEN_BOB: "lab-token-bob",
    SECRECON_LAB_USER_ALICE: "alice",
    SECRECON_LAB_USER_BOB: "bob",
    SECRECON_LAB_USER_ADMIN: "admin",
    SECRECON_LAB_PASSWORDS: JSON.stringify(["password1", "password2", "admin123", "correcthorse"]),
    SECRECON_LAB_DEFAULT_PAIRS: JSON.stringify([{ username: "admin", password: "admin123" }]),
    SECRECON_ACTIVE_OPERATOR: "Lab Operator",
  };
  for (const [k, v] of Object.entries(defaults)) if (!process.env[k]) process.env[k] = v;
}

/**
 * Keep the demo offline: the threat-intel enrichment only calls out for CVEs
 * that are not already cached. Seed the two fixture CVEs so no request leaves
 * the machine. (The KEV catalogue is already cached; if it is stale/absent the
 * enrichment degrades gracefully with a note.)
 */
function seedIntelCache(): void {
  const dir = join(process.cwd(), "data", "intel");
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  const file = join(dir, "epss-cache.json");
  let cache: Record<string, { at: number; epss: number }> = {};
  try {
    cache = JSON.parse(readFileSync(file, "utf8")) as typeof cache;
  } catch {
    /* start fresh */
  }
  const now = Date.now();
  for (const cve of ["CVE-2019-0211", "CVE-2021-41773"]) {
    if (!cache[cve]) cache[cve] = { at: now, epss: 0.001 };
  }
  writeFileSync(file, JSON.stringify(cache));
}

function line(label: string, value: string): void {
  console.log(`  ${label.padEnd(16)} ${value}`);
}

async function main(): Promise<void> {
  syntheticEnv();
  const manifest = parseYaml(readFileSync(SCOPE, "utf8")) as ScopeManifest;
  const scope = parseScope(manifest);
  await ensureFixtures(manifest);
  seedIntelCache();

  const auth = manifest.policy.activeTesting?.authorization;
  if (!auth) throw new Error("scope does not record an active-testing authorisation");
  const grant = grantForScope(manifest, process.env.SECRECON_ACTIVE_OPERATOR ?? "Lab Operator", auth.id);
  if (!grant) throw new Error("could not build a per-run active grant");

  console.log("── Active-testing demo (lab-only) ──");
  line("scope", manifest.scopeId);
  line("target", manifest.assets[0]?.value ?? "?");
  line("authorization", auth.id);
  line("operator", grant.operator);
  line("confirmation", confirmationPhrase(manifest.scopeId, auth.id));
  console.log("  (active testing is inert without this per-run confirmation)\n");

  const report = await runEngagement({
    scopePath: SCOPE,
    tenantId: "active-demo",
    assessOnly: true,
    activeGrant: grant,
    requestApproval: async (a) => ({
      actionId: a.id,
      approved: false,
      approver: "none",
      at: new Date().toISOString(),
    }),
    onNote: (n) => console.log(`  note: ${n}`),
  });

  const active = report.findings.filter((f) => f.validation || f.authorizationId);
  console.log(`\n── Active findings (${active.length}) ──`);
  for (const f of active) {
    console.log(`\n[${f.severity}] ${f.checkId}  (${f.confidence})`);
    line("title", f.title);
    line("target", f.target ?? f.assetRef);
    line("checkVersion", f.checkVersion ?? "?");
    line("validation", f.validation ? `${f.validation.mode}/${f.validation.adapter}@${f.validation.version}` : "?");
    line("authorization", f.authorizationId ?? "?");
    line("runId", f.runId ?? "?");
    line("impact", f.impact ?? "");
    line("remediation", f.remediation ?? "");
    for (const e of f.evidence) line("evidence", e);
  }

  const byCheck = active.reduce<Record<string, number>>((a, f) => {
    a[f.checkId] = (a[f.checkId] ?? 0) + 1;
    return a;
  }, {});
  console.log("\n── Summary ──");
  for (const [check, n] of Object.entries(byCheck).sort()) line(check, String(n));
  console.log("\nEvery finding above is a fixture-owned canary/marker. No data was extracted, no shell ran, nothing real was changed.");
}

main().catch((e) => {
  console.error("demo failed:", (e as Error).message);
  process.exit(1);
}).then(() => process.exit(0)); // the in-process fixture keeps the event loop alive
