import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Append-only audit log. Every agent decision, every proposed action, and
 * every human approval is written here as one JSON line. There is no API
 * to disable or rewrite it — the orchestrator holds only this writer.
 *
 * In production, point `sink` at an append-only store (e.g. an S3 object
 * lock bucket, or a Supabase table with RLS + no UPDATE/DELETE grant).
 */
export interface AuditEntry {
  at: string;
  scopeId: string;
  scopeHash: string;
  kind:
    | "engagement_start"
    | "finding"
    | "action_proposed"
    | "approval_requested"
    | "approval_decided"
    | "action_refused"
    | "agent_analysis"
    | "inference_routed"
    | "assessor_note"
    | "domain_verified"
    | "asset_discovered"
    | "drift"
    | "alert_sent"
    | "scheduled_run"
    | "remediation"
    | "ticket_created"
    | "active_gate"
    | "active_request"
    | "active_redirect"
    | "active_redirect_blocked"
    | "active_attempt"
    | "active_probe"
    | "active_poc"
    | "active_cleanup"
    | "active_framework"
    | "active_stop"
    | "engagement_end";
  data: unknown;
}

export class AuditLog {
  constructor(
    private readonly filePath: string,
    private readonly scopeId: string,
    private readonly scopeHash: string,
    /** Optional second sink (e.g. the database's append-only table). The file is always written first. */
    private readonly mirror?: (entry: AuditEntry) => void,
  ) {
    mkdirSync(dirname(filePath), { recursive: true });
  }

  write(kind: AuditEntry["kind"], data: unknown): void {
    const entry: AuditEntry = {
      at: new Date().toISOString(),
      scopeId: this.scopeId,
      scopeHash: this.scopeHash,
      kind,
      data,
    };
    appendFileSync(this.filePath, JSON.stringify(entry) + "\n", "utf8");
    this.mirror?.(entry);
  }
}
