/**
 * Role-based access control. Tenant isolation (who sees which data) is enforced
 * in Postgres by RLS; THIS layer decides what a signed-in user may DO within
 * their tenant. Four roles, least-privilege by default: a new user is a viewer.
 *
 * SSO/SAML: SecRecon consumes Supabase Auth sessions (see lib/auth/server.ts),
 * so enabling an enterprise IdP is Supabase configuration — add a SAML 2.0 or
 * OIDC provider in the Supabase dashboard and map it to the tenant. No code
 * change is needed here; the role still comes from the user's profile row.
 */
export type Role = "viewer" | "analyst" | "approver" | "admin";
export const ROLES: Role[] = ["viewer", "analyst", "approver", "admin"];

export type Permission = "view" | "triage" | "scan" | "approve" | "remediate" | "admin";

/** Each role's permissions. Higher roles are supersets, but the map is explicit so it is auditable. */
const GRANTS: Record<Role, Permission[]> = {
  viewer: ["view"],
  analyst: ["view", "triage", "scan"],
  approver: ["view", "triage", "scan", "approve"],
  admin: ["view", "triage", "scan", "approve", "remediate", "admin"],
};

/** Profile values from before RBAC (0001: owner | member), until migration 0006 has converted them. */
const LEGACY: Record<string, Role> = { owner: "admin", member: "analyst" };

/** Normalise an untrusted string to a known role, defaulting to the least-privileged viewer. */
export function roleOf(value: string | null | undefined): Role {
  if (ROLES.includes(value as Role)) return value as Role;
  return (value && LEGACY[value]) || "viewer";
}

export function can(role: Role, permission: Permission): boolean {
  return GRANTS[role].includes(permission);
}

export class ForbiddenError extends Error {
  constructor(public readonly permission: Permission, public readonly role: Role) {
    super(`role '${role}' lacks permission '${permission}'`);
    this.name = "ForbiddenError";
  }
}

/** Throw unless the role has the permission. Used by route guards. */
export function requirePermission(role: Role, permission: Permission): void {
  if (!can(role, permission)) throw new ForbiddenError(permission, role);
}
