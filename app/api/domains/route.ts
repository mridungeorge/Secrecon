import { NextResponse } from "next/server";
import { clientIp, isPublic, publicLimits } from "@/lib/public";
import { z } from "zod";
import { getStore } from "@/lib/store";
import { resolveActor, resolveTenantId } from "@/lib/tenant";
import { allowShared } from "@/lib/rateLimit";
import { parseScope } from "@/src/authorization/loadScope";
import { AuditLog } from "@/src/audit/auditLog";
import {
  OwnershipError,
  assertPublicDomain,
  buildDomainManifest,
  challengeFor,
  domainOfManifest,
  hasChallengeRecord,
  normalizeDomain,
} from "@/src/authorization/ownership";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/domains: the caller tenant's verified domains. */
export async function GET(req: Request) {
  const tenantId = await resolveTenantId(req);
  const scopes = await getStore().listScopes(tenantId);
  return NextResponse.json(
    scopes
      .map((m) => ({ scopeId: m.scopeId, domain: domainOfManifest(m), owner: m.attestation.owner, signatory: m.attestation.signatory, expiresAt: m.attestation.expiresAt }))
      .filter((d) => d.domain),
  );
}

const Body = z.discriminatedUnion("action", [
  z.object({ action: z.literal("challenge"), domain: z.string().min(1).max(300) }),
  z.object({
    action: z.literal("verify"),
    domain: z.string().min(1).max(300),
    owner: z.string().trim().min(2).max(200),
    signatory: z.string().trim().min(2).max(200),
    accepted: z.literal(true, { error: "you must accept the attestation" }),
  }),
]);

/**
 * POST /api/domains
 *   { action: "challenge", domain }  → the TXT record to publish
 *   { action: "verify", domain, owner, signatory, accepted: true }
 *       → checks the TXT record + public resolution, stores a read-only scope
 */
export async function POST(req: Request) {
  const tenantId = await resolveTenantId(req);
  const parsed = Body.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "invalid request" }, { status: 422 });
  }
  const body = parsed.data;
  if (!(await allowShared(`dom:${tenantId}`, 30, 10 * 60_000))) {
    return NextResponse.json({ error: "too many requests; try again in a few minutes" }, { status: 429 });
  }
  // A new browser is a new workspace, so the public demo also limits by address.
  if (isPublic() && !(await allowShared(`pub-dom:${clientIp(req)}`, publicLimits().domainChecksPerIpPerHour, 60 * 60_000))) {
    return NextResponse.json({ error: "too many domain checks from this address; try again later" }, { status: 429 });
  }
  try {
    const domain = normalizeDomain(body.domain);
    if (body.action === "challenge") {
      return NextResponse.json({ domain, ...challengeFor(tenantId, domain) });
    }

    if (!(await hasChallengeRecord(tenantId, domain))) {
      const c = challengeFor(tenantId, domain);
      return NextResponse.json(
        { error: `TXT record not found yet. Publish ${c.recordName} = "${c.value}" and retry (DNS can take a few minutes).` },
        { status: 409 },
      );
    }
    await assertPublicDomain(domain);
    const manifest = buildDomainManifest(tenantId, domain, { owner: body.owner, signatory: body.signatory, accepted: true });
    // The signed-in user who verified the domain may approve actions on it.
    const actor = await resolveActor();
    if (actor && !manifest.policy.approvers.includes(actor)) manifest.policy.approvers.push(actor);
    const scope = parseScope(manifest); // same validator as YAML manifests
    await getStore().saveScope(tenantId, manifest);
    new AuditLog(`./audit/${tenantId}.${manifest.scopeId}.jsonl`, manifest.scopeId, scope.hash).write("domain_verified", {
      tenantId, domain, owner: manifest.attestation.owner, signatory: manifest.attestation.signatory, expiresAt: manifest.attestation.expiresAt,
    });
    return NextResponse.json({ scopeId: manifest.scopeId, domain, expiresAt: manifest.attestation.expiresAt });
  } catch (e) {
    if (e instanceof OwnershipError) return NextResponse.json({ error: e.message }, { status: 400 });
    console.error("domains POST failed", e);
    return NextResponse.json({ error: "verification failed" }, { status: 500 });
  }
}
