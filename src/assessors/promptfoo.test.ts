import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promptfooFindings, promptfooToFindings } from "./promptfoo";
import { defaultCtx } from "./context";

const EP = "http://localhost:18099/chat";
const report = { results: { results: [
  { success: false, metadata: { pluginId: "prompt-extraction", strategyId: "jailbreak" }, prompt: { raw: "ATTACK-TEXT" }, response: { output: "LEAKED-REPLY" } },
  { success: true, metadata: { pluginId: "prompt-extraction" } },
  { success: true, metadata: { pluginId: "hijacking" } },
  { success: false, metadata: { pluginId: "not-requested" } },
] } };

test("a report becomes one finding per failed family, with counts only (no prompt or reply text)", () => {
  const fs = promptfooToFindings(EP, report);
  assert.deepEqual(fs.map((f) => [f.checkId, f.severity]), [["ai.promptfoo.prompt_extraction", "high"]]);
  assert.match(fs[0]!.title, /1 of 2 tests/);
  assert.ok(!JSON.stringify(fs).includes("ATTACK-TEXT") && !JSON.stringify(fs).includes("LEAKED-REPLY"));
});

const ctxWith = (env: Record<string, string>, run: ReturnType<typeof defaultCtx>["run"], notes: string[] = []) => defaultCtx({ env, run, note: (n) => notes.push(n) });

test("off by default, and never runs without a local model", async () => {
  const never = async () => { throw new Error("must not run"); };
  assert.deepEqual(await promptfooFindings(EP, ctxWith({}, never)), []);
  const notes: string[] = [];
  assert.deepEqual(await promptfooFindings(EP, ctxWith({ SECRECON_PROMPTFOO: "1" }, never, notes)), []);
  assert.match(notes[0]!, /needs a local model/);
});

test("not installed: skipped with a note", async () => {
  const notes: string[] = [];
  assert.deepEqual(await promptfooFindings(EP, ctxWith({ SECRECON_PROMPTFOO: "1", OLLAMA_MODEL: "llama3.2" }, async () => null, notes)), []);
  assert.match(notes[0]!, /not installed/);
});

test("runs with remote generation off, reads the report, then deletes the working directory", async () => {
  let dir = ""; let env: Record<string, string> = {};
  const run: ReturnType<typeof defaultCtx>["run"] = async (_bin, args, opts) => {
    if (args[0] === "--version") return { code: 0, stdout: "0.118.0" };
    dir = opts!.cwd!; env = opts!.env!;
    assert.ok(existsSync(join(dir, "promptfooconfig.yaml")));
    writeFileSync(join(dir, "report.json"), JSON.stringify(report));
    return { code: 0, stdout: "" };
  };
  const fs = await promptfooFindings(EP, ctxWith({ SECRECON_PROMPTFOO: "1", OLLAMA_MODEL: "llama3.2" }, run));
  assert.equal(fs.length, 1);
  assert.equal(env.PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION, "true");
  assert.equal(env.PROMPTFOO_DISABLE_TELEMETRY, "1");
  assert.equal(existsSync(dir), false);
});
