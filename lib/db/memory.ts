import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { AuditLog } from "../../src/audit/auditLog";
import type { Decision, EngagementSnapshot, SecStore, ActionItem, HistoryPoint } from "./types";
import { historyPoint } from "./history";
import type { RemediationRecord } from "../../src/remediation";
import type { TriageRecord } from "../../src/triage/sla";
import type { Finding } from "../../src/types";
import type { ScopeManifest } from "../../src/authorization/scope.schema";

/**
 * Default dev/single-process store. Keyed by tenant so the shape matches the
 * Supabase adapter; decisions are also written to the on-disk append-only
 * audit log. A multi-tenant deployment uses the Supabase adapter with RLS instead.
 *
 * Given a `file`, every change is also written there (owner-only, atomic
 * rename) and read back on start, so a single-box install keeps its
 * engagements, decisions and verified scopes across restarts.
 */
export class MemoryStore implements SecStore {
  readonly backend = "memory" as const;
  private byTenant = new Map<string, EngagementSnapshot>();
  private scopes = new Map<string, Map<string, ScopeManifest>>();

  constructor(private readonly file?: string) {
    if (!file || !existsSync(file)) return;
    const d = JSON.parse(readFileSync(file, "utf8")) as Saved;
    this.byTenant = new Map(Object.entries(d.byTenant ?? {}));
    this.past = new Map(Object.entries(d.past ?? {}));
    // The latest snapshot and the last history entry are one object in memory; keep it that way after a reload.
    for (const [t, snap] of this.byTenant) {
      const list = this.past.get(t);
      const i = list ? list.map((s) => s.id).lastIndexOf(snap.id) : -1;
      if (list && i >= 0) list[i] = snap;
    }
    this.remediations = new Map(Object.entries(d.remediations ?? {}));
    this.scopes = new Map(Object.entries(d.scopes ?? {}).map(([t, m]) => [t, new Map(Object.entries(m))]));
    this.triage = new Map(Object.entries(d.triage ?? {}).map(([t, m]) => [t, new Map(Object.entries(m))]));
    this.touched = new Map(Object.entries(d.touched ?? {}));
  }

  /** Last write per tenant, for retention. */
  private touched = new Map<string, string>();
  private touch(tenantId: string): void { this.touched.set(tenantId, new Date().toISOString()); }

  async purgeInactive(before: Date, which: (tenantId: string) => boolean): Promise<string[]> {
    const tenants = new Set([...this.byTenant.keys(), ...this.past.keys(), ...this.scopes.keys(), ...this.triage.keys(), ...this.remediations.keys()]);
    const gone = [...tenants].filter((t) => which(t) && !(new Date(this.touched.get(t) ?? 0) >= before));
    for (const t of gone) {
      for (const m of [this.byTenant, this.past, this.scopes, this.triage, this.remediations, this.touched] as Map<string, unknown>[]) m.delete(t);
    }
    if (gone.length) this.save();
    return gone;
  }

  /** True when this store survives a restart. */
  get durable(): boolean { return Boolean(this.file); }

  private save(): void {
    if (!this.file) return;
    const nested = <T>(m: Map<string, Map<string, T>>) => Object.fromEntries([...m].map(([t, inner]) => [t, Object.fromEntries(inner)]));
    const data: Saved = {
      byTenant: Object.fromEntries(this.byTenant),
      past: Object.fromEntries(this.past),
      remediations: Object.fromEntries(this.remediations),
      scopes: nested(this.scopes),
      triage: nested(this.triage),
      touched: Object.fromEntries(this.touched),
    };
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.tmp`;
    writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file);
  }

  async appendAudit(): Promise<void> {
    /* the JSONL file under ./audit is the log in this mode */
  }

  async saveScope(tenantId: string, m: ScopeManifest): Promise<void> {
    if (!this.scopes.has(tenantId)) this.scopes.set(tenantId, new Map());
    this.scopes.get(tenantId)!.set(m.scopeId, m);
    this.touch(tenantId);
    this.save();
  }

  async getScope(tenantId: string, scopeId: string): Promise<ScopeManifest | null> {
    return this.scopes.get(tenantId)?.get(scopeId) ?? null;
  }

  async listScopes(tenantId: string): Promise<ScopeManifest[]> {
    return [...(this.scopes.get(tenantId)?.values() ?? [])];
  }

  private past = new Map<string, EngagementSnapshot[]>();
  private remediations = new Map<string, RemediationRecord[]>();
  private triage = new Map<string, Map<string, TriageRecord>>();

  async setTriage(tenantId: string, rec: TriageRecord): Promise<void> {
    if (!this.triage.has(tenantId)) this.triage.set(tenantId, new Map());
    this.triage.get(tenantId)!.set(rec.findingId, { ...rec });
    this.touch(tenantId);
    this.save();
  }
  async getTriage(tenantId: string): Promise<Record<string, TriageRecord>> {
    return Object.fromEntries(this.triage.get(tenantId) ?? new Map());
  }
  /** Accurate first-seen: the earliest stored snapshot of this scope that still contains the finding id. */
  async firstSeenOf(tenantId: string, scopeId: string): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    for (const snap of (this.past.get(tenantId) ?? []).filter((s) => s.scopeId === scopeId && !s.sample)) {
      for (const f of snap.findings) if (!(f.id in out)) out[f.id] = snap.startedAt;
    }
    return out;
  }

  async setSnapshot(tenantId: string, snap: EngagementSnapshot): Promise<void> {
    this.byTenant.set(tenantId, snap);
    const list = this.past.get(tenantId) ?? [];
    list.push(snap);
    this.past.set(tenantId, list.slice(-200));
    this.touch(tenantId);
    this.save();
  }
  async previousFindings(tenantId: string, scopeId: string): Promise<{ findings: Finding[]; startedAt: string } | null> {
    // A recorded example is never the baseline a live run is compared with.
    const last = (this.past.get(tenantId) ?? []).filter((s) => s.scopeId === scopeId && !s.sample).at(-1);
    return last ? { findings: last.findings, startedAt: last.startedAt } : null;
  }
  async history(tenantId: string, scopeId: string, limit = 60): Promise<HistoryPoint[]> {
    return (this.past.get(tenantId) ?? []).filter((s) => s.scopeId === scopeId && !s.sample).slice(-limit).map(historyPoint);
  }
  async markApplied(tenantId: string, actionId: string, state: string, detail: string): Promise<void> {
    const a = this.byTenant.get(tenantId)?.actions.find((x) => x.id === actionId);
    if (a) Object.assign(a, { applied: state, appliedDetail: detail });
    this.touch(tenantId);
    this.save();
  }
  async saveRemediation(tenantId: string, rec: RemediationRecord): Promise<void> {
    const list = this.remediations.get(tenantId) ?? [];
    const i = list.findIndex((r) => r.id === rec.id);
    if (i >= 0) list[i] = { ...rec };
    else list.push({ ...rec });
    this.remediations.set(tenantId, list);
    this.touch(tenantId);
    this.save();
  }
  async listRemediations(tenantId: string): Promise<RemediationRecord[]> {
    return [...(this.remediations.get(tenantId) ?? [])];
  }
  async listScheduled(): Promise<{ tenantId: string; manifest: ScopeManifest }[]> {
    return [...this.scopes.entries()].flatMap(([tenantId, m]) => [...m.values()].filter((x) => x.policy.cadence !== "off").map((manifest) => ({ tenantId, manifest })));
  }

  async getSnapshot(tenantId: string): Promise<EngagementSnapshot | null> {
    return this.byTenant.get(tenantId) ?? null;
  }

  async recordDecision(
    tenantId: string,
    actionId: string,
    state: Decision,
    approver: string,
  ): Promise<ActionItem | null> {
    const snap = this.byTenant.get(tenantId);
    if (!snap) return null;
    const action = snap.actions.find((a) => a.id === actionId);
    if (!action) return null;
    action.state = state;
    this.touch(tenantId);
    this.save();
    new AuditLog(`./audit/${tenantId}.${snap.scopeId}.jsonl`, snap.scopeId, snap.scopeHash).write(
      "approval_decided",
      { actionId, state, approver, note: "tier-2 recorded as intent; host applies with its own creds" },
    );
    return action;
  }
}

/** On-disk shape of a durable MemoryStore. */
interface Saved {
  byTenant: Record<string, EngagementSnapshot>;
  past: Record<string, EngagementSnapshot[]>;
  remediations: Record<string, RemediationRecord[]>;
  scopes: Record<string, Record<string, ScopeManifest>>;
  triage: Record<string, Record<string, TriageRecord>>;
  touched?: Record<string, string>;
}
