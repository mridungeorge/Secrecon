import type { AssessCtx } from "./context";

/**
 * Microsoft Graph collector for the cloud/identity assessor. READ-ONLY: one
 * token POST, then GETs. App registration needs these application permissions
 * (admin-consented): User.Read.All, RoleManagement.Read.Directory,
 * Policy.Read.All, AuditLog.Read.All.
 *
 * Ownership: the credentials must belong to the tenant named in the scope
 * asset (its tenant id or one of its verified domains), or nothing is read.
 */

export interface TenantUser {
  upn: string;
  mfa: boolean;
  roles: string[];
  lastSignIn?: string;
}
export interface TenantConfig {
  tenant: string;
  settings: { legacyAuthEnabled?: boolean; securityDefaults?: boolean };
  users: TenantUser[];
  /** App registrations (non-human identities) and when each credential expires. Names only, never secret values. */
  apps?: { name: string; credentialEnds: string[] }[];
}

const GRAPH = "https://graph.microsoft.com/v1.0";
const PRIV_ROLE_NAMES = ["Global Administrator", "Privileged Role Administrator"];
const MAX_PAGES = 50;

class GraphError extends Error {
  constructor(public status: number, path: string) {
    super(`Graph ${path.split("?")[0]} returned HTTP ${status}`);
  }
}

export async function loadTenantFromGraph(assetValue: string, ctx: AssessCtx): Promise<TenantConfig | null> {
  const { AZURE_TENANT_ID: tenant, AZURE_CLIENT_ID: clientId, AZURE_CLIENT_SECRET: secret } = ctx.env;
  if (!tenant || !clientId || !secret) {
    ctx.note(`cloud assessment of ${assetValue} skipped: AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET are not set`);
    return null;
  }
  if (!/^[\w.-]+$/.test(tenant)) {
    ctx.note("cloud assessment skipped: AZURE_TENANT_ID is not a valid tenant id or domain");
    return null;
  }

  // --- token (client credentials) ---
  let token: string;
  try {
    const res = await ctx.fetchImpl(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", client_id: clientId, client_secret: secret, scope: "https://graph.microsoft.com/.default" }).toString(),
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) {
      ctx.note(`cloud assessment of ${assetValue} skipped: Entra token request failed (HTTP ${res.status}); check the AZURE_* values`);
      return null;
    }
    token = ((await res.json()) as { access_token: string }).access_token;
  } catch {
    ctx.note(`cloud assessment of ${assetValue} skipped: login.microsoftonline.com was unreachable`);
    return null;
  }

  /** GET every page of a collection. nextLink is followed only within Graph. */
  const list = async <T>(path: string): Promise<T[]> => {
    const out: T[] = [];
    let url: string | undefined = `${GRAPH}${path}`;
    for (let page = 0; url && page < MAX_PAGES; page++) {
      if (!url.startsWith("https://graph.microsoft.com/")) break;
      const res: Response = await ctx.fetchImpl(url, { headers: { authorization: `Bearer ${token}`, accept: "application/json" }, signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new GraphError(res.status, path);
      const body = (await res.json()) as { value?: T[]; "@odata.nextLink"?: string };
      out.push(...(body.value ?? []));
      url = body["@odata.nextLink"];
    }
    return out;
  };
  const get = async <T>(path: string): Promise<T> => {
    const res = await ctx.fetchImpl(`${GRAPH}${path}`, { headers: { authorization: `Bearer ${token}`, accept: "application/json" }, signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new GraphError(res.status, path);
    return (await res.json()) as T;
  };
  /** A section that needs a permission/licence the tenant may lack: note it and carry on. */
  const optional = async <T>(what: string, f: () => Promise<T>): Promise<T | null> => {
    try {
      return await f();
    } catch (e) {
      ctx.note(`cloud: ${what} unavailable (${(e as Error).message})`);
      return null;
    }
  };

  // --- ownership: these credentials must be for the tenant in scope ---
  let org: { id: string; verifiedDomains?: { name: string }[] }[];
  try {
    org = await list("/organization?$select=id,verifiedDomains");
  } catch (e) {
    ctx.note(`cloud assessment of ${assetValue} skipped: ${(e as Error).message}`);
    return null;
  }
  const want = assetValue.toLowerCase();
  const names = org.flatMap((o) => [o.id, ...(o.verifiedDomains ?? []).map((d) => d.name)]).map((n) => n.toLowerCase());
  if (!names.includes(want)) {
    ctx.note(`cloud assessment of ${assetValue} refused: the AZURE_* credentials belong to a different tenant`);
    return null;
  }

  // --- users + MFA registration (AuditLog.Read.All) ---
  const users = new Map<string, TenantUser>();
  const reg = await optional("MFA registration report", () =>
    list<{ userPrincipalName: string; isMfaRegistered: boolean; userType?: string }>(
      "/reports/authenticationMethods/userRegistrationDetails?$select=userPrincipalName,isMfaRegistered,userType",
    ),
  );
  for (const r of reg ?? []) {
    users.set(r.userPrincipalName.toLowerCase(), { upn: r.userPrincipalName, mfa: r.isMfaRegistered, roles: r.userType === "guest" ? ["Guest"] : ["User"] });
  }

  // --- privileged role members (RoleManagement.Read.Directory) ---
  const roles = (await optional("directory roles", () => list<{ id: string; displayName: string }>("/directoryRoles?$select=id,displayName"))) ?? [];
  for (const role of roles.filter((r) => PRIV_ROLE_NAMES.includes(r.displayName))) {
    const members = (await optional(`${role.displayName} members`, () =>
      list<{ userPrincipalName?: string; displayName?: string }>(`/directoryRoles/${encodeURIComponent(role.id)}/members?$select=userPrincipalName,displayName`))) ?? [];
    for (const m of members) {
      const upn = m.userPrincipalName ?? m.displayName ?? "unknown-principal";
      const u = users.get(upn.toLowerCase()) ?? { upn, mfa: true, roles: [] }; // MFA unknown for non-user principals: don't claim a gap
      if (!users.has(upn.toLowerCase())) users.set(upn.toLowerCase(), u);
      u.roles.push(role.displayName);
    }
  }

  // --- guests + last sign-in (User.Read.All + AuditLog.Read.All, Entra ID P1) ---
  const guests = await optional("guest sign-in activity", () =>
    list<{ userPrincipalName: string; signInActivity?: { lastSignInDateTime?: string } }>(
      "/users?$filter=userType eq 'Guest'&$select=userPrincipalName,signInActivity",
    ),
  );
  for (const g of guests ?? []) {
    const key = g.userPrincipalName.toLowerCase();
    const u = users.get(key) ?? { upn: g.userPrincipalName, mfa: true, roles: ["Guest"] };
    if (!users.has(key)) users.set(key, u);
    if (!u.roles.includes("Guest")) u.roles.push("Guest");
    u.lastSignIn = g.signInActivity?.lastSignInDateTime;
  }

  // --- legacy authentication (Policy.Read.All) ---
  const sd = await optional("security defaults policy", () => get<{ isEnabled: boolean }>("/policies/identitySecurityDefaultsEnforcementPolicy"));
  const securityDefaults = sd?.isEnabled;
  let legacyAuthEnabled: boolean | undefined;
  if (securityDefaults === true) {
    legacyAuthEnabled = false; // security defaults block legacy auth
  } else {
    type CA = { state: string; conditions?: { clientAppTypes?: string[]; users?: { includeUsers?: string[] } }; grantControls?: { builtInControls?: string[] } };
    const ca = await optional("Conditional Access policies", () => list<CA>("/identity/conditionalAccess/policies"));
    if (ca) {
      const blocksLegacy = ca.some(
        (p) =>
          p.state === "enabled" &&
          (p.conditions?.clientAppTypes ?? []).some((t) => t === "exchangeActiveSync" || t === "other") &&
          (p.grantControls?.builtInControls ?? []).includes("block") &&
          (p.conditions?.users?.includeUsers ?? []).includes("All"),
      );
      legacyAuthEnabled = !blocksLegacy;
    }
  }

  // --- non-human identities: app registration credentials (Application.Read.All, optional) ---
  type App = { displayName?: string; passwordCredentials?: { endDateTime?: string }[]; keyCredentials?: { endDateTime?: string }[] };
  const appRegs = await optional("app registration credentials", () => list<App>("/applications?$select=displayName,passwordCredentials,keyCredentials"));
  const apps = appRegs?.map((a) => ({
    name: a.displayName ?? "unnamed app",
    credentialEnds: [...(a.passwordCredentials ?? []), ...(a.keyCredentials ?? [])].map((c) => c.endDateTime ?? "").filter(Boolean),
  }));

  return { tenant: assetValue, settings: { legacyAuthEnabled, securityDefaults }, users: [...users.values()], apps };
}
