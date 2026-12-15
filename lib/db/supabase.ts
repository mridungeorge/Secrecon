import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { Finding } from "../../src/types";
import { buildCoverage } from "../validation";
import type { ActionItem, Decision, DetectionRule, EngagementSnapshot, HistoryPoint, SecStore } from "./types";
import { historyPoint } from "./history";
import type { RemediationRecord } from "../../src/remediation";
import type { TriageRecord } from "../../src/triage/sla";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const toFinding = (r: any): Finding => ({
  id: r.id, checkId: r.check_id, assetKind: r.asset_kind ?? "ai", assetRef: r.asset_ref, title: r.title,
  description: r.description, severity: r.severity, evidence: r.evidence ?? [],
  mapping: r.mapping ?? {}, confidence: r.confidence, ...(r.extra ?? {}),
});
import type { Asset, ScopeManifest } from "../../src/authorization/scope.schema";
import { parseScope } from "../../src/authorization/loadScope";

/**
 * Supabase-backed store (the multi-tenant path). Activated when SUPABASE_URL and
 * SUPABASE_SERVICE_ROLE_KEY are set. Writes carry an explicit tenant_id and
 * reads filter by it (defence in depth); the hard isolation boundary is RLS
 * in supabase/migrations/0001_init.sql, enforced on any client that reaches
 * the tables with a user JWT. The service-role key stays server-side only.
 */
export class SupabaseStore implements SecStore {
  readonly backend = "supabase" as const;
  private db: SupabaseClient;

  constructor(url: string, serviceKey: string) {
    this.db = createClient(url, serviceKey, { auth: { persistSession: false } });
  }

  /** scopes.id is globally unique in the schema, so it is stored namespaced by tenant. */
  private sid(tenantId: string, scopeId: string): string {
    return `${tenantId}/${scopeId}`;
  }
  private must(what: string, res: { error: { message: string } | null }): void {
    if (res.error) throw new Error(`supabase ${what}: ${res.error.message}`);
  }

  async setSnapshot(tenantId: string, s: EngagementSnapshot): Promise<void> {
    this.must("engagement", await this.db.from("engagements").upsert({
      id: s.id, tenant_id: tenantId, scope_id: this.sid(tenantId, s.scopeId), scope_hash: s.scopeHash,
      posture: s.posture, started_at: s.startedAt, finished_at: s.finishedAt,
      analysis: s.analysis ?? null,
      summary: { trigger: s.trigger ?? "manual", drift: s.drift ?? null, compliance: s.compliance ?? null, identityRisk: s.identityRisk ?? null, point: historyPoint(s) },
    }));
    if (s.findings.length) {
      this.must("findings", await this.db.from("findings").upsert(
        s.findings.map((f) => ({
          id: f.id, tenant_id: tenantId, engagement_id: s.id, check_id: f.checkId, asset_kind: f.assetKind,
          asset_ref: f.assetRef, title: f.title, description: f.description,
          severity: f.severity, evidence: f.evidence, mapping: f.mapping, confidence: f.confidence,
          extra: { cves: f.cves, intel: f.intel, priority: f.priority, candidate: f.candidate, metrics: f.metrics, proposals: f.proposals },
        })),
      ));
    }
    if (s.actions.length) {
      this.must("actions", await this.db.from("actions").upsert(
        s.actions.map((a) => ({
          id: a.id, tenant_id: tenantId, engagement_id: s.id, finding_id: a.findingId,
          title: a.title, tier: a.tier, owasp: a.owasp, plan: a.plan, state: a.state,
          extra: { assetRef: a.assetRef, remediator: a.remediator, targetKey: a.targetKey, applied: a.applied, appliedDetail: a.appliedDetail },
        })),
      ));
    }
    if (s.detections.length) {
      this.must("detections", await this.db.from("detections").insert(
        s.detections.map((d) => ({
          tenant_id: tenantId, engagement_id: s.id, format: d.format, title: d.title,
          body: d.body, covers_checks: d.coversChecks,
        })),
      ));
    }
  }

  async getSnapshot(tenantId: string): Promise<EngagementSnapshot | null> {
    const { data: eng } = await this.db
      .from("engagements").select("*").eq("tenant_id", tenantId)
      .order("started_at", { ascending: false }).limit(1).maybeSingle();
    if (!eng) return null;

    const [{ data: fRows }, { data: aRows }, { data: dRows }] = await Promise.all([
      this.db.from("findings").select("*").eq("tenant_id", tenantId).eq("engagement_id", eng.id),
      this.db.from("actions").select("*").eq("tenant_id", tenantId).eq("engagement_id", eng.id),
      this.db.from("detections").select("*").eq("tenant_id", tenantId).eq("engagement_id", eng.id),
    ]);

    const findings = (fRows ?? []).map(toFinding).sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    const actions: ActionItem[] = (aRows ?? []).map((r) => ({
      id: r.id, findingId: r.finding_id, title: r.title, tier: r.tier,
      owasp: r.owasp ?? [], plan: r.plan, state: r.state as Decision, ...(r.extra ?? {}),
    }));
    const detections: DetectionRule[] = (dRows ?? []).map((r) => ({
      format: r.format, title: r.title, body: r.body, coversChecks: r.covers_checks ?? [],
    }));

    return {
      id: eng.id, scopeId: String(eng.scope_id).slice(tenantId.length + 1), scopeHash: eng.scope_hash ?? "", startedAt: eng.started_at,
      finishedAt: eng.finished_at ?? eng.started_at, findings, actions, detections,
      coverage: buildCoverage(findings, detections), posture: eng.posture ?? 0,
      analysis: eng.analysis ?? undefined,
      trigger: eng.summary?.trigger ?? "manual", drift: eng.summary?.drift ?? undefined,
      compliance: eng.summary?.compliance ?? undefined, identityRisk: eng.summary?.identityRisk ?? undefined,
    };
  }

  private async latestForScope(tenantId: string, scopeId: string) {
    const { data } = await this.db.from("engagements").select("id, started_at").eq("tenant_id", tenantId).eq("scope_id", this.sid(tenantId, scopeId))
      .order("started_at", { ascending: false }).limit(1).maybeSingle();
    return data;
  }
  async previousFindings(tenantId: string, scopeId: string): Promise<{ findings: Finding[]; startedAt: string } | null> {
    const eng = await this.latestForScope(tenantId, scopeId);
    if (!eng) return null;
    const { data } = await this.db.from("findings").select("*").eq("tenant_id", tenantId).eq("engagement_id", eng.id);
    return { findings: (data ?? []).map(toFinding), startedAt: eng.started_at };
  }
  async history(tenantId: string, scopeId: string, limit = 60): Promise<HistoryPoint[]> {
    const { data } = await this.db.from("engagements").select("id, started_at, posture, summary").eq("tenant_id", tenantId).eq("scope_id", this.sid(tenantId, scopeId))
      .order("started_at", { ascending: false }).limit(limit);
    return (data ?? []).reverse().map((e) => ({
      id: e.id, startedAt: e.started_at, posture: e.posture ?? 0, total: 0, critical: 0, high: 0, added: 0, resolved: 0, coverage: 0, trigger: "manual" as const,
      ...(e.summary?.point ?? {}),
    }));
  }
  async markApplied(tenantId: string, actionId: string, state: string, detail: string): Promise<void> {
    const snap = await this.getSnapshot(tenantId);
    const a = snap?.actions.find((x) => x.id === actionId);
    if (!snap || !a) return;
    this.must("action update", await this.db.from("actions").update({
      extra: { assetRef: a.assetRef, remediator: a.remediator, targetKey: a.targetKey, applied: state, appliedDetail: detail },
    }).eq("tenant_id", tenantId).eq("engagement_id", snap.id).eq("id", actionId));
  }
  async saveRemediation(tenantId: string, r: RemediationRecord): Promise<void> {
    this.must("remediation", await this.db.from("remediations").upsert({
      id: r.id, tenant_id: tenantId, action_id: r.actionId, remediator: r.remediator, asset_ref: r.assetRef, lab_only: r.labOnly,
      mode: r.mode, state: r.state, inverse: r.inverse, approver: r.approver, detail: r.detail, at: r.at,
    }));
  }
  async listRemediations(tenantId: string): Promise<RemediationRecord[]> {
    const { data } = await this.db.from("remediations").select("*").eq("tenant_id", tenantId).order("at", { ascending: true });
    return (data ?? []).map((r) => ({
      id: r.id, actionId: r.action_id, remediator: r.remediator, assetRef: r.asset_ref, labOnly: r.lab_only, mode: r.mode,
      state: r.state, inverse: r.inverse, approver: r.approver, detail: r.detail, at: r.at,
    }));
  }
  /** Service-role read across tenants: used only by the server-side scheduler, never by a request handler. */
  async listScheduled(): Promise<{ tenantId: string; manifest: ScopeManifest }[]> {
    const { data } = await this.db.from("scopes").select("id, tenant_id, policy").in("policy->>cadence", ["daily", "weekly"]);
    const out: { tenantId: string; manifest: ScopeManifest }[] = [];
    for (const r of data ?? []) {
      const manifest = await this.getScope(r.tenant_id, String(r.id).slice(String(r.tenant_id).length + 1));
      if (manifest) out.push({ tenantId: r.tenant_id, manifest });
    }
    return out;
  }

  /** Mirror an audit entry into the append-only audit_log table. */
  async rateAllow(key: string, max: number, windowMs: number): Promise<boolean> {
    const { data, error } = await this.db.rpc("secrecon_rate_allow", { p_key: key, p_max: max, p_window_ms: windowMs });
    if (error) throw new Error(error.message);
    return data === true;
  }

  async setTriage(tenantId: string, rec: TriageRecord): Promise<void> {
    this.must("triage", await this.db.from("triage").upsert({
      tenant_id: tenantId, finding_id: rec.findingId, state: rec.state, set_by: rec.by, at: rec.at, note: rec.note ?? null,
    }));
  }
  async getTriage(tenantId: string): Promise<Record<string, TriageRecord>> {
    const { data } = await this.db.from("triage").select("*").eq("tenant_id", tenantId);
    const out: Record<string, TriageRecord> = {};
    for (const r of data ?? []) out[r.finding_id] = { findingId: r.finding_id, state: r.state, by: r.set_by, at: r.at, note: r.note ?? undefined };
    return out;
  }

  async appendAudit(tenantId: string, e: { scopeId: string; scopeHash: string; kind: string; data: unknown }): Promise<void> {
    this.must("audit", await this.db.from("audit_log").insert({ tenant_id: tenantId, scope_id: e.scopeId, scope_hash: e.scopeHash, kind: e.kind, data: e.data ?? {} }));
  }

  async saveScope(tenantId: string, m: ScopeManifest): Promise<void> {
    const { error } = await this.db.from("scopes").upsert({
      id: this.sid(tenantId, m.scopeId), tenant_id: tenantId, attestation: m.attestation, policy: m.policy,
      hash: parseScope(m).hash, expires_at: m.attestation.expiresAt,
    });
    if (error) throw new Error(`saveScope: ${error.message}`);
    // Replace the asset list for this scope (tenant-filtered).
    await this.db.from("assets").delete().eq("tenant_id", tenantId).eq("scope_id", this.sid(tenantId, m.scopeId));
    const { error: aErr } = await this.db.from("assets").insert(
      m.assets.map((a) => ({
        tenant_id: tenantId, scope_id: this.sid(tenantId, m.scopeId), kind: a.kind, type: a.type, value: a.value,
        descriptor: "descriptor" in a ? (a.descriptor ?? null) : null, lab_only: a.labOnly,
      })),
    );
    if (aErr) throw new Error(`saveScope assets: ${aErr.message}`);
  }

  async getScope(tenantId: string, scopeId: string): Promise<ScopeManifest | null> {
    const { data: s } = await this.db.from("scopes").select("*").eq("tenant_id", tenantId).eq("id", this.sid(tenantId, scopeId)).maybeSingle();
    if (!s) return null;
    const { data: rows } = await this.db.from("assets").select("*").eq("tenant_id", tenantId).eq("scope_id", this.sid(tenantId, scopeId));
    return {
      version: 1, scopeId, attestation: s.attestation, policy: s.policy,
      assets: (rows ?? []).map((r) => ({
        kind: r.kind, type: r.type, value: r.value, labOnly: r.lab_only,
        ...(r.descriptor ? { descriptor: r.descriptor } : {}),
      })) as Asset[],
    };
  }

  async listScopes(tenantId: string): Promise<ScopeManifest[]> {
    const { data } = await this.db.from("scopes").select("id").eq("tenant_id", tenantId);
    const out = await Promise.all((data ?? []).map((r) => this.getScope(tenantId, String(r.id).slice(tenantId.length + 1))));
    return out.filter((m): m is ScopeManifest => m !== null);
  }

  async recordDecision(
    tenantId: string, actionId: string, state: Decision, approver: string,
  ): Promise<ActionItem | null> {
    // Action ids repeat across engagements (same finding, same id): decide the latest one only.
    const { data: eng } = await this.db.from("engagements").select("id").eq("tenant_id", tenantId).order("started_at", { ascending: false }).limit(1).maybeSingle();
    if (!eng) return null;
    const { data } = await this.db
      .from("actions")
      .update({ state, decided_by: approver, decided_at: new Date().toISOString() })
      .eq("tenant_id", tenantId).eq("engagement_id", eng.id).eq("id", actionId).select().maybeSingle();
    if (!data) return null;
    await this.db.from("audit_log").insert({
      tenant_id: tenantId, kind: "approval_decided", data: { actionId, state, approver },
    });
    return {
      id: data.id, findingId: data.finding_id, title: data.title, tier: data.tier,
      owasp: data.owasp ?? [], plan: data.plan, state: data.state, ...(data.extra ?? {}),
    };
  }
}
