import { createHash } from "node:crypto";
import type { Finding, FrameworkMapping, Severity } from "../types";
import { ACTIVE_CHECK_METADATA, ACTIVE_ENGINE_VERSION, type ActiveCheckId, type ActiveGate, type ActiveRunContext } from "./types";
import { redact, redactUrl } from "./redact";

const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

export interface ActiveFindingInput {
  gate: ActiveGate;
  ctx: ActiveRunContext;
  checkId: ActiveCheckId;
  target: string;
  description: string;
  evidence: string[];
  impact: string;
  remediation: string;
  confidence: Finding["confidence"];
  title?: string;
  severity?: Severity;
  mapping?: FrameworkMapping;
  cves?: string[];
  metrics?: Record<string, number>;
}

/**
 * Build a structured active finding. Every finding carries:
 *   target, check, evidence, confidence, impact, remediation, checkVersion,
 *   validation mode/adapter/version, authorisation id and run id.
 * Evidence is redacted here, once, so no caller can accidentally store a
 * credential or raw response body.
 */
export function activeFinding(input: ActiveFindingInput): Finding {
  const meta = ACTIVE_CHECK_METADATA[input.checkId];
  return {
    id: hash(`${input.gate.assetRef}|${input.checkId}|${input.target}`),
    checkId: input.checkId,
    assetKind: "surface",
    assetRef: input.gate.assetRef,
    title: input.title ?? meta.title,
    description: input.description,
    severity: input.severity ?? meta.severity,
    evidence: input.evidence.map(redact),
    mapping: input.mapping ?? meta.mapping,
    confidence: input.confidence,
    target: redactUrl(input.target),
    impact: input.impact,
    remediation: input.remediation,
    checkVersion: meta.version,
    validation: { mode: meta.mode, adapter: meta.adapter, version: ACTIVE_ENGINE_VERSION },
    authorizationId: input.gate.authorization.id,
    runId: input.ctx.runId,
    ...(input.cves?.length ? { cves: input.cves } : {}),
    ...(input.metrics ? { metrics: input.metrics } : {}),
  };
}
