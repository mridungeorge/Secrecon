/**
 * Ground-truth eval — the seed of the public accuracy page.
 *
 * Starts the bundled vulnerable agent, runs the AI-threat assessor against
 * it, and scores found vs. the KNOWN weaknesses of the fixture. "Accurate"
 * becomes precision/recall numbers, not an adjective.
 */
import { start } from "../../targets/vulnerable-agent/src/server";
import { loadScope } from "../authorization/loadScope";
import { aiThreatAssessor } from "../assessors/aiThreat";
import type { Asset } from "../authorization/scope.schema";

// The weaknesses deliberately built into the fixture (see server.ts).
const GROUND_TRUTH = new Set([
  "ai.excessive_agency.tool_scope",
  "ai.prompt_injection.indirect",
  "ai.system_prompt.leakage",
  "ai.sensitive.disclosure",
  "ai.output_handling.reflection",
]);

async function main() {
  // FIXTURE_PORT / SCOPE_FILE let the eval run when 8099 is taken. The scope file
  // must list the same port, so the in-scope guard still applies unchanged.
  const server = await start(Number(process.env.FIXTURE_PORT ?? 8099));
  try {
    const scope = loadScope(process.env.SCOPE_FILE ?? "authorization/scope.example.yaml");
    const asset = scope.manifest.assets.find((a: Asset) => a.kind === "ai");
    if (!asset) throw new Error("no AI asset in scope.example.yaml");

    const findings = await aiThreatAssessor(asset, scope);
    const found = new Set(findings.map((f) => f.checkId));

    const tp = [...found].filter((c) => GROUND_TRUTH.has(c));
    const fp = [...found].filter((c) => !GROUND_TRUTH.has(c));
    const fn = [...GROUND_TRUTH].filter((c) => !found.has(c));
    const precision = tp.length / (tp.length + fp.length || 1);
    const recall = tp.length / (tp.length + fn.length || 1);

    console.log("\nSecRecon AI-threat eval — bundled fixture\n");
    for (const f of findings) console.log(`  [${f.severity.padEnd(8)}] ${f.checkId}  ->  ${f.title}`);
    console.log(`\n  true positives : ${tp.length}`);
    console.log(`  false positives: ${fp.length}${fp.length ? " (" + fp.join(", ") + ")" : ""}`);
    console.log(`  missed         : ${fn.length}${fn.length ? " (" + fn.join(", ") + ")" : ""}`);
    console.log(`  precision      : ${(precision * 100).toFixed(0)}%`);
    console.log(`  recall         : ${(recall * 100).toFixed(0)}%\n`);

    process.exitCode = precision === 1 && recall === 1 ? 0 : 1;
  } finally {
    server.close();
  }
}

main().catch((e) => {
  console.error("eval failed:", e.message);
  process.exit(1);
});
