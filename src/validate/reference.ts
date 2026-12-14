/**
 * Independent reference scanners, for VALIDATION — not for a verdict of their
 * own. SecRecon's accuracy cannot be judged against fixtures it ships with, so
 * this runs established read-only tools over the SAME scope and reports where
 * they agree, where SecRecon found something they did not (possible false
 * positive OR unique coverage), and where they found something SecRecon did not
 * (possible miss). It never changes the verdict automatically; a human reads it.
 *
 * All three tools are read-only / passive as invoked here:
 *   - OWASP ZAP *baseline* (`-I`, no active attack) — passive web checks;
 *   - nmap service/version detection (`-sV`, no NSE exploit scripts);
 *   - Prowler (read-only cloud posture).
 * Each is optional: absent → skipped with a note, never a failure. Nothing here
 * weaponises anything, and the ownership gate still applies to the scope.
 */
export type RefSeverity = "info" | "low" | "medium" | "high" | "critical";
export interface RefFinding { tool: "zap" | "nmap" | "prowler" | "nessus" | "openvas"; category: string; severity: RefSeverity; title: string; ref: string }

const RISK: Record<string, RefSeverity> = { "0": "info", "1": "low", "2": "medium", "3": "high" };

/** OWASP ZAP baseline JSON report → normalized findings. Maps common alerts to SecRecon categories. */
export function parseZapBaseline(report: unknown): RefFinding[] {
  const doc = report as { site?: { alerts?: { name?: string; riskcode?: string; alertRef?: string; instances?: unknown[] }[] }[] };
  const out: RefFinding[] = [];
  for (const site of doc?.site ?? []) {
    for (const a of site.alerts ?? []) {
      const name = (a.name ?? "").toLowerCase();
      const category =
        /content security policy|x-content-type|x-frame|strict-transport|header/.test(name) ? "web.headers"
        : /cookie/.test(name) ? "web.cookie"
        : /server|version|x-powered|disclos|technolog/.test(name) ? "web.tech"
        : /tls|ssl|certificate|https/.test(name) ? "web.tls"
        : "web.other";
      out.push({ tool: "zap", category, severity: RISK[a.riskcode ?? "0"] ?? "info", title: a.name ?? "ZAP alert", ref: a.alertRef ?? "" });
    }
  }
  return out;
}

/** nmap -oX XML (very small reader; no deps). Open ports → network.port, version+CVE hints → network.cve. */
export function parseNmapXml(xml: string): RefFinding[] {
  const out: RefFinding[] = [];
  const ports = xml.match(/<port\b[^>]*>[\s\S]*?<\/port>/g) ?? [];
  for (const p of ports) {
    if (!/<state\s+state="open"/.test(p)) continue;
    const portid = /portid="(\d+)"/.exec(p)?.[1] ?? "?";
    const svc = /<service\b([^>]*)\/?>/.exec(p)?.[1] ?? "";
    const name = /name="([^"]*)"/.exec(svc)?.[1] ?? "unknown";
    const product = /product="([^"]*)"/.exec(svc)?.[1] ?? "";
    const version = /version="([^"]*)"/.exec(svc)?.[1] ?? "";
    out.push({ tool: "nmap", category: "network.port", severity: "info", title: `open ${portid}/tcp ${name} ${product} ${version}`.trim(), ref: portid });
  }
  // nmap --script vulners / vuln output embeds CVE ids in <script> output.
  for (const cve of new Set(xml.match(/CVE-\d{4}-\d{4,7}/g) ?? [])) {
    out.push({ tool: "nmap", category: "network.cve", severity: "high", title: cve, ref: cve });
  }
  return out;
}

/** Prowler JSON (native `-M json`): array of check results. Only FAILs count. */
export function parseProwler(report: unknown): RefFinding[] {
  const rows = (Array.isArray(report) ? report : (report as { findings?: unknown[] })?.findings) as
    | { Status?: string; status?: string; Severity?: string; severity?: string; CheckID?: string; check_id?: string; CheckTitle?: string; check_title?: string; ServiceName?: string; service_name?: string }[]
    | undefined;
  const out: RefFinding[] = [];
  for (const r of rows ?? []) {
    const status = (r.Status ?? r.status ?? "").toUpperCase();
    if (status !== "FAIL") continue;
    const sev = (r.Severity ?? r.severity ?? "medium").toLowerCase();
    const service = (r.ServiceName ?? r.service_name ?? "").toLowerCase();
    const id = (r.CheckID ?? r.check_id ?? "").toLowerCase();
    const category =
      /iam|accessanalyzer|identity|entra|rbac/.test(service + id) ? "cloud.identity"
      : /s3|storage|bucket|blob/.test(service + id) ? "cloud.storage"
      : /cloudtrail|logging|monitor|config/.test(service + id) ? "cloud.logging"
      : /ec2|vpc|network|firewall|securitygroup|nsg/.test(service + id) ? "cloud.network"
      : "cloud.other";
    out.push({ tool: "prowler", category, severity: (["info", "low", "medium", "high", "critical"].includes(sev) ? sev : "medium") as RefSeverity, title: r.CheckTitle ?? r.check_title ?? r.CheckID ?? "Prowler check", ref: r.CheckID ?? r.check_id ?? "" });
  }
  return out;
}

const attr = (tag: string, name: string) => new RegExp(`${name}="([^"]*)"`).exec(tag)?.[1] ?? "";
const nessusSev = (n: string): RefSeverity => (["info", "low", "medium", "high", "critical"][Number(n)] as RefSeverity) ?? "info";

/**
 * Nessus v2 (.nessus) report → reference findings. The operator runs their own
 * licensed Nessus scan; SecRecon only READS the exported file (no scan is run
 * here). Report > ReportHost > ReportItem, severity is a 0–4 attribute, CVEs
 * are <cve> child elements. Dedup is by plugin + port.
 */
export function parseNessus(xml: string): RefFinding[] {
  const out: RefFinding[] = [];
  const seen = new Set<string>();
  for (const item of xml.match(/<ReportItem\b[\s\S]*?<\/ReportItem>|<ReportItem\b[^>]*\/>/g) ?? []) {
    const open = /<ReportItem\b[^>]*>/.exec(item)?.[0] ?? item;
    const pluginId = attr(open, "pluginID");
    const port = attr(open, "port");
    const sevNum = attr(open, "severity");
    if (sevNum === "0") continue; // informational
    const key = `${pluginId}|${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const name = attr(open, "pluginName") || "Nessus finding";
    const svc = (attr(open, "svc_name") || "").toLowerCase();
    const hasCve = /<cve>/.test(item);
    const category = hasCve ? "network.cve" : /http|www|ssl|tls/.test(svc) ? "web.tech" : "network.port";
    out.push({ tool: "nessus", category, severity: nessusSev(sevNum), title: name, ref: pluginId || key });
  }
  return out;
}

/**
 * OpenVAS / Greenbone GMP report (get_reports_response XML) → reference findings.
 * As with Nessus, the operator runs their own scan and SecRecon reads the
 * report. Each <result> has <threat>, numeric <severity>, and an <nvt> with a
 * CVSS base. threat "Log" is informational and skipped.
 */
const gvmSev = (threat: string, severity: string): RefSeverity => {
  const s = Number(severity);
  if (!Number.isNaN(s) && s > 0) return s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : "low";
  return ({ high: "high", medium: "medium", low: "low" }[threat.toLowerCase()] ?? "info") as RefSeverity;
};
export function parseOpenvas(xml: string): RefFinding[] {
  const out: RefFinding[] = [];
  for (const r of xml.match(/<result\b[\s\S]*?<\/result>/g) ?? []) {
    const threat = /<threat>([^<]*)<\/threat>/.exec(r)?.[1] ?? "";
    if (/^log$/i.test(threat.trim())) continue; // informational
    const severity = /<severity>([^<]*)<\/severity>/.exec(r)?.[1] ?? "";
    const name = /<name>([^<]*)<\/name>/.exec(r)?.[1] ?? "OpenVAS result";
    const oid = /<nvt\b[^>]*\boid="([^"]*)"/.exec(r)?.[1] ?? "";
    const cve = /CVE-\d{4}-\d{4,7}/.exec(r)?.[0];
    const port = /<port>([^<]*)<\/port>/.exec(r)?.[1] ?? "";
    const category = cve ? "network.cve" : /443|8443|http|ssl|tls/i.test(port + name) ? "web.tech" : "network.port";
    out.push({ tool: "openvas", category, severity: gvmSev(threat, severity), title: name, ref: cve ?? oid });
  }
  return out;
}

/** Map a SecRecon checkId to the coarse category used for cross-tool comparison. */
export function categoryOf(checkId: string): string | null {
  if (checkId === "web.security_headers.missing") return "web.headers";
  if (checkId === "web.cookie.insecure") return "web.cookie";
  if (checkId === "web.tech_disclosure") return "web.tech";
  if (checkId.startsWith("web.tls") || checkId === "web.no_tls" || checkId === "web.http_not_redirected") return "web.tls";
  if (checkId === "network.exposed_service") return "network.port";
  if (checkId === "network.service_cve") return "network.cve";
  if (checkId.startsWith("cloud.cspm.storage") ) return "cloud.storage";
  if (checkId.startsWith("cloud.cspm.network")) return "cloud.network";
  if (checkId.startsWith("cloud.cspm.logging")) return "cloud.logging";
  if (checkId.startsWith("identity.") || checkId.startsWith("cloud.ciem.")) return "cloud.identity";
  return null;
}
