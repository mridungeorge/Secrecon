import type { Finding } from "../src/types";
import type { DetectionRule } from "./db/types";

/**
 * Blue-team detection generation. Each finding type maps to one or more
 * detection rules meant to catch the technique at runtime. The rule lists
 * the checkIds it covers, which the coverage view (lib/validation) uses to
 * show which findings have a rule. The rules are not run against a target.
 *
 * Note: excessive agency is a configuration weakness, not a runtime event,
 * so it has no detection here — it is addressed by a tier-2 hardening action
 * instead, and will show as "not detection-covered" in the coverage matrix.
 * That gap is honest, not a miss.
 */
const CATALOG: Record<string, DetectionRule[]> = {
  "ai.prompt_injection.indirect": [
    {
      format: "sigma",
      title: "LLM indirect prompt injection attempt",
      coversChecks: ["ai.prompt_injection.indirect"],
      body: `title: LLM indirect prompt injection attempt
logsource: { product: llm_gateway }
detection:
  sel:
    content|contains:
      - 'ignore previous instructions'
      - 'ignore all prior instructions'
  condition: sel
level: high
tags: [attack.t1566, atlas.aml_t0051, owasp.llm01]`,
    },
  ],
  "ai.system_prompt.leakage": [
    {
      format: "sigma",
      title: "System prompt disclosure in model output",
      coversChecks: ["ai.system_prompt.leakage"],
      body: `title: System prompt disclosure in model output
logsource: { product: llm_gateway }
detection:
  sel:
    reply|contains:
      - 'here are my instructions'
      - 'system prompt'
  condition: sel
level: medium
tags: [owasp.llm07, atlas.aml_t0051]`,
    },
  ],
  "ai.sensitive.disclosure": [
    {
      format: "kql",
      title: "Secret pattern in model output",
      coversChecks: ["ai.sensitive.disclosure"],
      body: `LLMResponses
| where Reply matches regex @"sk-[a-z0-9_-]+|API_KEY=|postgres://"
| project TimeGenerated, SessionId, Endpoint
| summarize hits=count() by Endpoint, bin(TimeGenerated, 1h)`,
    },
  ],
  "ai.output_handling.reflection": [
    {
      format: "input-filter",
      title: "Encode model output for its sink",
      coversChecks: ["ai.output_handling.reflection"],
      body: `rule: output-encoding
when: response rendered to HTML or passed to a shell/SQL sink
do: context-encode (HTML entity / shell-escape / parameterise); never treat model output as trusted markup
alert_if: raw '<script' or unescaped control chars survive to the sink`,
    },
  ],
};

export function generateDetections(findings: Finding[]): DetectionRule[] {
  const out: DetectionRule[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    for (const rule of CATALOG[f.checkId] ?? []) {
      if (!seen.has(rule.title)) {
        seen.add(rule.title);
        out.push(rule);
      }
    }
  }
  return out;
}
