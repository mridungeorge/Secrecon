/**
 * Public mode (SECRECON_PUBLIC=1): anyone with the link can use the console without an account.
 *
 * Each browser gets its own workspace, keyed by a random id in an httpOnly cookie. Nobody sees another
 * visitor's results, the operator's estate is never offered, nothing is applied or sent anywhere
 * (no remediation, no tickets, no active testing), runs are rate-limited, and a visitor's data is deleted
 * after SECRECON_PUBLIC_RETENTION_DAYS (default 7). A visitor can still only scan a public domain after
 * proving ownership with a DNS record.
 *
 * Edge-safe: imported by proxy.ts, so no Node APIs here.
 */
type Env = Record<string, string | undefined>;

export const VISITOR_COOKIE = "sr_visitor";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Public mode is on only when asked for and sign-in is off (with sign-in on, accounts already isolate people). */
export function isPublic(env: Env = process.env): boolean {
  const authOn = Boolean((env.NEXT_PUBLIC_SUPABASE_URL ?? env.SUPABASE_URL) && env.NEXT_PUBLIC_SUPABASE_ANON_KEY);
  return env.SECRECON_PUBLIC === "1" && !authOn;
}

export function retentionDays(env: Env = process.env): number {
  const n = Number(env.SECRECON_PUBLIC_RETENTION_DAYS ?? 7);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 90) : 7;
}

/** The visitor id in a Cookie header, if it is a well-formed random id. */
export function visitorId(cookieHeader: string | null | undefined): string | null {
  for (const part of (cookieHeader ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === VISITOR_COOKIE) {
      const id = v.join("=").trim().toLowerCase();
      return UUID.test(id) ? id : null;
    }
  }
  return null;
}

/** Visitor workspaces are prefixed so they can never collide with a real tenant id or the dev tenant. */
export const visitorTenant = (id: string) => `v_${id}`;
export const isVisitorTenant = (tenantId: string) => /^v_[0-9a-f-]{36}$/.test(tenantId);

/** The client address as Caddy reports it (the app listens on loopback, so only Caddy can set it). */
export function clientIp(req: Request): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
}

/** Limits for anonymous use; each can be tuned in the environment. */
export function publicLimits(env: Env = process.env) {
  const n = (v: string | undefined, d: number) => (Number(v) > 0 ? Number(v) : d);
  return {
    runsPerIpPerHour: n(env.SECRECON_PUBLIC_RUNS_PER_IP, 3),
    runsPerDay: n(env.SECRECON_PUBLIC_RUNS_PER_DAY, 100),
    concurrentRuns: n(env.SECRECON_PUBLIC_CONCURRENT_RUNS, 3),
    domainChecksPerIpPerHour: n(env.SECRECON_PUBLIC_DOMAIN_CHECKS_PER_IP, 20),
  };
}
