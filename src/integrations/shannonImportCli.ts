import { constants, openSync, fstatSync, readSync, closeSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { loadScope } from "../authorization/loadScope";
import { AuditLog } from "../audit/auditLog";
import { importShannonSarif, SHANNON_REPORT_MAX_BYTES } from "./shannonReport";

function readReport(path: string): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > SHANNON_REPORT_MAX_BYTES) throw new Error("Report must be a regular file no larger than 5 MiB");
    const buffer = Buffer.alloc(SHANNON_REPORT_MAX_BYTES + 1);
    let bytes = 0;
    while (bytes < buffer.length) {
      const count = readSync(fd, buffer, bytes, buffer.length - bytes, null);
      if (!count) break;
      bytes += count;
    }
    if (bytes > SHANNON_REPORT_MAX_BYTES) throw new Error("Report exceeds 5 MiB");
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, bytes));
  } finally { closeSync(fd); }
}

try {
  const { values } = parseArgs({ options: {
    scope: { type: "string" }, target: { type: "string" }, report: { type: "string" },
    "report-origin": { type: "string" }, out: { type: "string" },
  } });
  if (!values.scope || !values.target || !values.report) throw new Error("Usage: npm run import:shannon -- --scope scope.yaml --target http://localhost:8098 --report report.sarif [--report-origin http://host.docker.internal:8098] [--out new-file.json]");
  const scope = loadScope(values.scope);
  const output = importShannonSarif(readReport(values.report), scope, values.target, values["report-origin"]);
  // Fixed audit basename: scopeId is data, never interpolated into a path.
  new AuditLog("audit/shannon-imports.jsonl", scope.manifest.scopeId, scope.hash).write("assessor_note", {
    adapter: "keygraph-shannon-sarif-import", reportSha256: output.reportSha256,
    target: output.target, reportOrigin: output.reportOrigin, imported: output.findings.length,
    skipped: output.skipped, assessmentCompleteness: output.assessmentCompleteness, independentlyVerified: false,
  });
  const json = JSON.stringify(output, null, 2) + "\n";
  if (values.out) writeFileSync(values.out, json, { flag: "wx", mode: 0o600 });
  else process.stdout.write(json);
} catch {
  // Report-controlled parser/URL errors must not echo secrets to the terminal.
  console.error("Shannon import refused. Check arguments, file limits, SARIF structure and exact lab scope. Existing output files are never overwritten.");
  process.exitCode = 1;
}
