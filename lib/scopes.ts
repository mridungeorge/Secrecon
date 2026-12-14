import { existsSync, readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";
import { parseScope } from "../src/authorization/loadScope";
import type { ScopeManifest } from "../src/authorization/scope.schema";
import { domainOfManifest } from "../src/authorization/ownership";
import { isAuthEnabled } from "./auth/config";
import { getStore } from "./store";
import { DEV_TENANT } from "./tenant";

/**
 * The scopes a tenant can run from the app:
 *   selftest  the bundled labOnly fixtures
 *   estate    the operator's hand-written manifest (authorization/scope.yaml),
 *             visible ONLY to the operator's own tenant
 *   <scopeId> a domain this tenant verified
 */
export type ScopeKind = "selftest" | "estate" | "domain";
export interface ScopeEntry {
  key: string;
  kind: ScopeKind;
  label: string;
  manifest: ScopeManifest;
}

const selftestPath = () => process.env.SECRECON_SELFTEST_SCOPE || "authorization/scope.example.yaml";
const estatePath = () => process.env.SECRECON_SCOPE_FILE || "authorization/scope.yaml";

/** The estate file belongs to one tenant: SECRECON_ESTATE_TENANT, or the dev tenant when auth is off. */
const estateOwner = () => process.env.SECRECON_ESTATE_TENANT?.trim() || (isAuthEnabled() ? "" : process.env.SECRECON_TENANT || DEV_TENANT);
function mayUseEstate(tenantId: string): boolean {
  const owner = estateOwner();
  return owner !== "" && owner === tenantId;
}
/** The estate manifest and its owning tenant, for the scheduler. */
export function estateForScheduler(): { tenantId: string; manifest: ScopeManifest } | null {
  const manifest = estateOwner() ? loadFile(estatePath()) : null;
  return manifest ? { tenantId: estateOwner(), manifest } : null;
}

function loadFile(path: string): ScopeManifest | null {
  try {
    return existsSync(path) ? parseScope(parseYaml(readFileSync(path, "utf8"))).manifest : null;
  } catch {
    return null; // invalid or expired: not offered
  }
}

export async function listScopeEntries(tenantId: string): Promise<ScopeEntry[]> {
  const out: ScopeEntry[] = [];
  const self = loadFile(selftestPath());
  if (self) out.push({ key: "selftest", kind: "selftest", label: "Self-test (bundled fixtures)", manifest: self });
  if (mayUseEstate(tenantId)) {
    const estate = loadFile(estatePath());
    if (estate) out.push({ key: "estate", kind: "estate", label: `Your estate (${estate.scopeId})`, manifest: estate });
  }
  for (const m of await getStore().listScopes(tenantId)) {
    const domain = domainOfManifest(m);
    if (domain) out.push({ key: m.scopeId, kind: "domain", label: domain, manifest: m });
  }
  return out;
}

/** Resolve a scope key from a request. Unknown or not-permitted keys return null. */
export async function resolveScopeEntry(tenantId: string, key: string | null): Promise<ScopeEntry | null> {
  return (await listScopeEntries(tenantId)).find((e) => e.key === (key || "selftest")) ?? null;
}
