# Keygraph Shannon report integration

SecRecon now supports offline SARIF 2.1.0 report imports from
[KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon).
The existing `shannon-mock` remains a separate fixture-only adapter.

## Usage

From the SecRecon directory in Ubuntu:

```bash
npm run import:shannon -- \
  --scope authorization/scope.active-lab.yaml \
  --target http://localhost:8098 \
  --report /absolute/path/to/report.sarif \
  --out /absolute/path/to/new-import.json
```

This reads a local report and writes normalized SecRecon findings. It performs
no network requests, installs no package and invokes no Shannon worker.
Existing output files are refused. The command records the import digest and
counts in `audit/shannon-imports.jsonl`.

Reports written by a Docker scan may name a different origin. Map it only
when it denotes the SAME authorized lab application:

```bash
# Add this to the command above only when appropriate:
--report-origin http://host.docker.internal:8098
```

The mapping is an operator assertion, not proof of target identity. The target
must be an exact manifest origin, loopback, and labOnly. Every imported endpoint
must match the report origin and any configured active path allowlist.
Out-of-scope endpoints are skipped and counted; they are never fetched.
The scope attestation must still be valid. There is no active-testing grant:
this operation reads a report and does not authorize or run any active test.

## Supported upstream shape

Based on Shannon's documented SARIF and published benchmark sample reviewed
2026-12-14:
- SARIF `version: "2.1.0"`, `runs[].tool.driver.name: "Shannon"`;
- `runs[].properties.target` identifies the report origin;
- `results[].ruleId` is one of `shannon/injection`, `shannon/xss`,
  `shannon/auth`, `shannon/authz`, `shannon/ssrf`, `shannon/miscellaneous`;
- only `properties.status: "exploited"` claims are imported;
- `webRequest.target` binds each result to the lab endpoint.

Unconfirmed, unsupported, duplicate and out-of-scope results are counted
separately. Malformed logs, missing result arrays, wrong tools, more than
20 runs/500 results, and files over 5 MiB fail closed.
SARIF `error/warning/note` maps to `high/medium/low`; this format does not
preserve critical versus high severity, so this importer does not infer it.

All imports are low confidence and labelled external. Their validation mode
is passive: SecRecon did not reproduce a finding. A supplied report can be
forged; its SHA-256 supports correlation, not authenticity. Completeness is
never asserted; a failed invocation is marked `reported-failure`.
No automatic remediation is triggered and imports are not yet persisted into
the dashboard findings store.

Raw messages, Markdown, code snippets, request/response bodies, credential
fields, and payload-bearing endpoint paths are not copied into findings.
The importer retains fixed category descriptions, report/finding/endpoint
fingerprints and the lab origin. Review the original report privately for
vulnerability-specific evidence.

## Verification

- Added nine regression tests for import format, status filtering,
  scope/origin checks, Docker remapping, redaction by omission, deduplication,
  size limits, malformed input and incomplete assessments.
- Full suite: 204 tests passed; production build passed.
- Actual upstream sample `benchmark/photoview-deepseek-v4-flash.sarif`
  imported successfully in a format-compatibility smoke test: 16 imported,
  2 excluded by scope checks. This sample describes another application;
  it is NOT a finding about SecRecon or its bundled lab.

## Execution is separate

This integration does not install or launch Shannon, replay exploits, or
claim that SecRecon's HTTP budgets govern external autonomous agents.
Automatic execution requires a separately enforceable isolated runtime;
free-text framework rules are insufficient to enforce SecRecon's scope and
request controls. Existing Shannon mock findings remain clearly labelled.

References:
- [Shannon configuration and SARIF format](https://github.com/KeygraphHQ/shannon/blob/main/docs/configuration.md)
- [Upstream sample](https://github.com/KeygraphHQ/shannon/blob/main/benchmark/photoview-deepseek-v4-flash.sarif)
