import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { Finding, Severity } from "../types";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import { defaultCtx, type AssessCtx } from "./context";

/**
 * Authenticated host / OS-level audit (credentialed scan) over SSH. READ-ONLY:
 * it runs a fixed, constant set of inspection commands the operator can read in
 * this file — no payloads, no changes, nothing from user input reaches the
 * remote shell. This is where most real findings live (OS end-of-life, weak
 * sshd policy, services bound locally), which an unauthenticated external scan
 * cannot see.
 *
 * It is tier-1 and every one of these must hold or nothing connects:
 *   - the asset is a `surface`/`host` carrying an `ssh` block and `owned: true`,
 *   - policy.allowValidation is true,
 *   - the host is labOnly OR its ownership is DNS-verified (re-checked here),
 *   - a bare IP is refused (ownership can only be proven for a name).
 * The SSH user/key come from environment variables the manifest names; the
 * manifest never holds the credential itself. A scheduled run has
 * allowValidation off, so this never runs unattended.
 */
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);

/** Fixed read-only probes. The remote command strings are constants defined here, never built from input. */
export const HOST_PROBES = {
  os: "cat /etc/os-release 2>/dev/null",
  kernel: "uname -r 2>/dev/null",
  sshd: "sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null",
  listening: "ss -H -tln 2>/dev/null || netstat -tln 2>/dev/null",
} as const;
export type HostProbe = keyof typeof HOST_PROBES;

// Distributions whose named release is past (or near) end of standard support.
const EOL: Record<string, { eol: string[]; soon?: string[] }> = {
  ubuntu: { eol: ["14.04", "16.04", "18.04", "20.04"], soon: ["22.04"] },
  debian: { eol: ["8", "9", "10"], soon: ["11"] },
  centos: { eol: ["6", "7", "8"] },
  rhel: { eol: ["6", "7"] },
};

export function parseOsRelease(text: string): { id: string; version: string; pretty: string } | null {
  const get = (k: string) => new RegExp(`^${k}=\"?([^\"\\n]+)\"?`, "m").exec(text)?.[1]?.trim();
  const id = (get("ID") ?? "").toLowerCase();
  const version = (get("VERSION_ID") ?? "").replace(/"/g, "");
  if (!id || !version) return null;
  return { id, version, pretty: get("PRETTY_NAME") ?? `${id} ${version}` };
}

/** sshd -T (lowercase directives) or sshd_config (mixed case): read the two settings that matter most. */
export function parseSshd(text: string): { rootLogin?: string; passwordAuth?: string } {
  const val = (k: string) => new RegExp(`^\\s*${k}\\s+(\\S+)`, "im").exec(text)?.[1]?.toLowerCase();
  return { rootLogin: val("permitrootlogin"), passwordAuth: val("passwordauthentication") };
}

/** Listening TCP sockets from `ss -tln` / `netstat -tln`, de-duplicated to port numbers. */
export function parseListening(text: string): number[] {
  const ports = new Set<number>();
  for (const m of text.matchAll(/[\d.*\]:]:(\d{1,5})\b/g)) {
    const p = Number(m[1]);
    if (p > 0 && p < 65536) ports.add(p);
  }
  return [...ports].sort((a, b) => a - b);
}

/** Build findings from already-collected probe outputs. Pure, so it is fully unit-tested. */
export function hostFindings(assetRef: string, out: Partial<Record<HostProbe, string>>): Finding[] {
  const findings: Finding[] = [];
  const mk = (checkId: string, title: string, sev: Severity, description: string, evidence: string[], mapping: Finding["mapping"], confidence: Finding["confidence"] = "high"): Finding =>
    ({ id: hash(assetRef + checkId), checkId, assetKind: "surface", assetRef, title, description, severity: sev, evidence, mapping, confidence });

  const os = out.os ? parseOsRelease(out.os) : null;
  if (os) {
    const table = EOL[os.id];
    const major = os.version.split(".").slice(0, os.id === "ubuntu" ? 2 : 1).join(".");
    if (table?.eol.includes(os.version) || table?.eol.includes(major)) {
      findings.push(mk("host.os_eol", `Operating system past end of life: ${os.pretty}`, "high",
        "The host runs an OS release that no longer receives security updates, so new vulnerabilities will never be patched. Defend: upgrade to a supported release on a planned schedule; isolate the host until then.",
        [`os-release: ${os.pretty}`], { owaspWeb: ["A06"], attack: ["T1190"], ism: ["ISM-1501", "ISM-1690"] }));
    } else if (table?.soon?.includes(os.version) || table?.soon?.includes(major)) {
      findings.push(mk("host.os_eol_soon", `Operating system approaching end of life: ${os.pretty}`, "low",
        "This OS release is nearing end of standard support. Defend: plan the upgrade before support ends so the host does not fall out of patching.",
        [`os-release: ${os.pretty}`], { owaspWeb: ["A06"] }, "medium"));
    }
  }

  if (out.sshd) {
    const s = parseSshd(out.sshd);
    if (s.rootLogin && s.rootLogin !== "no" && s.rootLogin !== "prohibit-password" && s.rootLogin !== "forced-commands-only") {
      findings.push(mk("host.ssh.root_login", "SSH permits direct root login", "high",
        `sshd is configured with PermitRootLogin ${s.rootLogin}. Direct root login removes accountability and is a prime brute-force target. Defend: set PermitRootLogin no (or prohibit-password) and use a named account with sudo.`,
        [`PermitRootLogin ${s.rootLogin}`], { attack: ["T1021.004", "T1078"], ism: ["ISM-1506"] }));
    }
    if (s.passwordAuth === "yes") {
      findings.push(mk("host.ssh.password_auth", "SSH allows password authentication", "medium",
        "sshd accepts password logins, which are exposed to brute-force and credential-stuffing. Defend: set PasswordAuthentication no and use key-based (or certificate) authentication, with MFA where possible.",
        ["PasswordAuthentication yes"], { attack: ["T1110", "T1021.004"], ism: ["ISM-1402"] }));
    }
  }

  if (out.listening) {
    const ports = parseListening(out.listening);
    if (ports.length) {
      findings.push(mk("host.listening_services", `${ports.length} TCP service(s) listening on the host`, "info",
        "Services the host is listening on, seen from inside (an authenticated view that complements the external port scan). Review anything that should not be running, and confirm host-based firewall rules match. Services bound to 0.0.0.0 that need not be internet-facing should bind to localhost or sit behind the firewall.",
        [ports.join(", ")], { attack: ["T1046"] }, "high"));
    }
  }
  return findings;
}

function hostOf(value: string): string {
  try { return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase(); } catch { return value.toLowerCase(); }
}

export async function hostAuditAssessor(asset: Asset, scope: LoadedScope, ctx: AssessCtx = defaultCtx()): Promise<Finding[]> {
  if (asset.kind !== "surface" || asset.type !== "host" || !asset.ssh) return [];
  const p = scope.manifest.policy;
  scope.assertInScope(asset.value);
  const host = hostOf(asset.value);
  const refuse = (why: string) => { ctx.note(`host audit of ${host || asset.value} refused: ${why}`); return [] as Finding[]; };
  if (!host) return refuse("not a valid host");
  if (!asset.owned) return refuse("the asset is not attested as owned (set owned: true)");
  if (!p.allowValidation) return refuse("authenticated host audit needs policy.allowValidation");
  const local = host === "localhost" || host.startsWith("127.");
  if (!asset.labOnly && !local) {
    if (isIP(host)) return refuse("a real host must be listed by name so its ownership can be verified");
    let owns = false;
    try { owns = await ctx.ownsHost(host); } catch { owns = false; }
    if (!owns) return refuse("ownership of this host is not DNS-verified right now");
  }

  const user = ctx.env[asset.ssh.userEnv];
  if (!user) return refuse(`${asset.ssh.userEnv} (SSH user) is not set on this server`);
  const identity = asset.ssh.identityEnv ? ctx.env[asset.ssh.identityEnv] : undefined;
  const base = ["-p", String(asset.ssh.port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10", ...(identity ? ["-i", identity] : [])];
  const target = `${user}@${host}`;

  const out: Partial<Record<HostProbe, string>> = {};
  let connected = false;
  for (const probe of Object.keys(HOST_PROBES) as HostProbe[]) {
    const r = await ctx.run("ssh", [...base, target, HOST_PROBES[probe]], { timeoutMs: 30_000 });
    if (r === null) return refuse("the ssh client is not installed on this server");
    if (r.code !== 0 && !r.stdout.trim()) continue;
    connected = true;
    out[probe] = r.stdout;
  }
  if (!connected) return refuse("could not read anything over SSH (check the host, credentials and that the key is authorised)");
  return hostFindings(asset.value, out);
}
