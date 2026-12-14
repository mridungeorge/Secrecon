import { ownsHost } from "../authorization/ownership";
import { promises as dns } from "node:dns";
import { connect } from "node:net";
import { execFile } from "node:child_process";
import type { ActiveRunContext } from "../active/types";

/**
 * What an assessor is given besides the asset and scope. Everything that
 * touches the outside world is injectable so tests never hit the network.
 */
export interface AssessCtx {
  /** Operator-visible note (shown in the trace / CLI), e.g. "skipped: X not configured". */
  note(msg: string): void;
  env: Record<string, string | undefined>;
  fetchImpl: (url: string, init?: RequestInit) => Promise<Response>;
  dns: {
    resolveTxt(name: string): Promise<string[][]>;
    resolveMx(name: string): Promise<{ exchange: string }[]>;
  };
  /** DNS lookup of one record type, flattened to strings. Rejects when there is no such record. */
  resolve(name: string, rrtype: "A" | "AAAA" | "CNAME" | "MX" | "NS"): Promise<string[]>;
  /** One TCP connect (no payload sent). Used only by the gated port scanner. */
  tcpProbe(host: string, port: number, timeoutMs: number): Promise<{ open: boolean; banner?: string }>;
  /**
   * Run an installed analysis tool (semgrep, trivy, …) with an argument array:
   * never a shell. Resolves null when the binary is not installed.
   */
  run(bin: string, args: string[], opts?: { cwd?: string; timeoutMs?: number; env?: Record<string, string> }): Promise<{ code: number; stdout: string } | null>;
  /** Tenant the engagement runs for (ownership challenges are bound to it). */
  tenantId: string;
  /** DNS-TXT ownership check for this tenant. Used again at the moment of any active probe of a real host. */
  ownsHost(host: string): Promise<boolean>;
  /**
   * Present only when the scope enables active testing AND this run carries a
   * matching per-run grant. Absent = active tests skip; default off.
   */
  active?: ActiveRunContext;
}

function tcpProbe(host: string, port: number, timeoutMs: number): Promise<{ open: boolean; banner?: string }> {
  return new Promise((resolve) => {
    const sock = connect({ host, port });
    let banner = "";
    const done = (open: boolean) => {
      sock.destroy();
      resolve({ open, banner: banner ? banner.slice(0, 200) : undefined });
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.once("error", () => done(false));
    sock.once("connect", () => setTimeout(() => done(true), 600)); // brief wait for a greeting banner (SSH, SMTP, FTP)
    sock.on("data", (d) => { banner += d.toString("latin1"); });
  });
}

function run(bin: string, args: string[], opts: { cwd?: string; timeoutMs?: number; env?: Record<string, string> } = {}): Promise<{ code: number; stdout: string } | null> {
  return new Promise((resolve) => {
    execFile(bin, args, { cwd: opts.cwd, env: opts.env ? { ...process.env, ...opts.env } : process.env, timeout: opts.timeoutMs ?? 600_000, maxBuffer: 64 * 1024 * 1024 }, (err, stdout) => {
      if (err && (err as NodeJS.ErrnoException).code === "ENOENT") return resolve(null);
      resolve({ code: err ? (typeof (err as { code?: unknown }).code === "number" ? ((err as { code: number }).code) : 1) : 0, stdout: String(stdout) });
    });
  });
}

async function resolveRr(name: string, rrtype: "A" | "AAAA" | "CNAME" | "MX" | "NS"): Promise<string[]> {
  if (rrtype === "MX") return (await dns.resolveMx(name)).map((m) => m.exchange);
  return (await dns.resolve(name, rrtype)) as string[];
}

export function defaultCtx(over: Partial<AssessCtx> = {}): AssessCtx {
  return {
    note: () => {},
    env: process.env,
    fetchImpl: (url, init) => fetch(url, init),
    dns: { resolveTxt: (n) => dns.resolveTxt(n), resolveMx: (n) => dns.resolveMx(n) },
    resolve: resolveRr,
    tcpProbe,
    run,
    tenantId: "cli",
    ownsHost(host: string) { return ownsHost(this.tenantId, host); },
    ...over,
  };
}

/** Mask an identity (UPN / email) so no full address lands in evidence or audit. */
export function maskIdentity(id: string): string {
  const [local, domain] = id.split("@");
  return domain ? `${(local ?? "")[0] ?? "?"}***@${domain}` : `${id.slice(0, 1)}***`;
}
