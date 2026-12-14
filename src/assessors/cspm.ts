import { createHash, createHmac, createSign } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Finding, Severity } from "../types";
import { maskIdentity, type AssessCtx } from "./context";

/**
 * Cloud security posture (CSPM) + entitlements (CIEM) for AWS, Azure and GCP.
 * Read-only by construction:
 *   - Azure and GCP: GET requests, plus GCP's getIamPolicy (a read that uses POST).
 *   - AWS: only Describe* / Get* / List* actions are permitted by `awsQuery`.
 *   - every request goes to that provider's own API hosts, nowhere else.
 * Ownership: each collector first proves the credentials belong to the account
 * named in scope and refuses otherwise, so a mistyped asset can never assess
 * someone else's account. Use read-only roles: AWS SecurityAudit, Azure Reader,
 * GCP roles/iam.securityReviewer.
 */
const hash = (s: string) => createHash("sha1").update(s).digest("base64url").slice(0, 12);
const cap = (xs: string[], n = 25) => (xs.length > n ? [...xs.slice(0, n), `…and ${xs.length - n} more`] : xs);
/** Ports that should never be open to the whole internet. */
export const SENSITIVE_PORTS: Record<number, string> = { 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB" };
const ANY = new Set(["*", "0.0.0.0/0", "::/0", "internet", "any"]);

function mk(ref: string, check: string, title: string, severity: Severity, description: string, evidence: string[], mapping: Finding["mapping"]): Finding {
  return { id: hash(ref + check), checkId: check, assetKind: "cloud", assetRef: ref, title, description, severity, evidence: cap(evidence), mapping, confidence: "high" };
}
const exposedPorts = (from: number, to: number) => Object.entries(SENSITIVE_PORTS).filter(([p]) => Number(p) >= from && Number(p) <= to).map(([p, n]) => `${p}/${n}`);

const F = {
  publicStorage: (ref: string, ev: string[]) => mk(ref, "cloud.cspm.storage_public", `${ev.length} storage location(s) allow public access`, "critical",
    "Storage that anyone on the internet can read is the most common cause of cloud data leaks. Defend: block public access at the account level, remove public grants, and serve genuinely public files through a CDN with its own bucket.", ev, { attack: ["T1530"], owaspWeb: ["A01", "A05"] }),
  openNetwork: (ref: string, ev: string[]) => mk(ref, "cloud.cspm.network_open", `${ev.length} firewall rule(s) expose administrative or database ports to the internet`, "high",
    "Remote-admin and database ports reachable from any address are found by scanners within minutes and attacked with password guessing and known exploits. Defend: restrict the source to your VPN or bastion range, or use a managed access service; never 0.0.0.0/0.", ev, { attack: ["T1190", "T1133"], owaspWeb: ["A05"] }),
  logging: (ref: string, ev: string[]) => mk(ref, "cloud.cspm.logging_disabled", "Audit logging is not fully enabled", "medium",
    "Without a central audit trail you cannot detect or investigate account misuse. Defend: enable organisation-wide audit logging to a separate, write-protected destination and alert on changes to it.", ev, { attack: ["T1562.008"], owaspWeb: ["A09"] }),
  encryption: (ref: string, ev: string[]) => mk(ref, "cloud.cspm.encryption_weak", "Encryption in transit or at rest is not enforced", "medium",
    "Data can be stored or sent without the protection your policy assumes. Defend: enforce HTTPS-only access and a minimum of TLS 1.2, and turn on default encryption for new volumes.", ev, { owaspWeb: ["A02"] }),
  root: (ref: string, ev: string[]) => mk(ref, "cloud.cspm.root_account", "The root account is not locked down", "critical",
    "The root user can do anything and cannot be restricted by policy. Defend: enable hardware MFA on root, delete its access keys, and use it only for the few tasks that require it.", ev, { attack: ["T1078.004"], owaspWeb: ["A07"] }),
  keyAge: (ref: string, ev: string[]) => mk(ref, "identity.nhi.stale_keys", `${ev.length} long-lived access key(s) older than 90 days`, "medium",
    "Old static keys are the credentials most often found in leaked code and compromised laptops. Defend: rotate or delete them, and replace static keys with short-lived role credentials.", ev, { attack: ["T1078.004", "T1552.001"], owaspWeb: ["A07"], ism: ["ISM-1685"] }),
  adminSprawl: (ref: string, ev: string[], sev: Severity = "high") => mk(ref, "cloud.ciem.admin_sprawl", `${ev.length} identit${ev.length === 1 ? "y holds" : "ies hold"} full administrative access`, sev,
    "Every standing administrator is a full-compromise path if its credentials are stolen. Defend: reduce to the minimum, grant narrower roles, and use just-in-time elevation for the rest.", ev, { attack: ["T1098", "T1078.004"], owaspWeb: ["A01"], ism: ["ISM-1883", "ISM-1508"] }),
  trust: (ref: string, ev: string[], sev: Severity) => mk(ref, "cloud.ciem.external_trust", `${ev.length} role(s) or binding(s) grant access to outside identities`, sev,
    "Access granted to other accounts or to \"anyone\" extends your trust boundary to parties you don't control. Defend: confirm each external party is expected, add conditions (external ID, organisation ID), and remove wildcards.", ev, { attack: ["T1098.001", "T1078.004"], owaspWeb: ["A01"], ism: ["ISM-1883"] }),
};

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

async function getJson(ctx: AssessCtx, url: string, hosts: RegExp, init: RequestInit = {}): Promise<Json> {
  if (!hosts.test(new URL(url).hostname)) throw new Error(`refused request to unexpected host ${new URL(url).hostname}`);
  const res = await ctx.fetchImpl(url, { ...init, signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw Object.assign(new Error(`${new URL(url).hostname}${new URL(url).pathname.slice(0, 60)} returned HTTP ${res.status}`), { status: res.status });
  return (await res.json()) as Json;
}
/** Run one check; a failure (usually a missing read permission) becomes a note, not an aborted assessment. */
async function section<T>(ctx: AssessCtx, ref: string, what: string, fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch (e) {
    ctx.note(`${ref}: ${what} not checked (${(e as Error).message})`);
    return null;
  }
}

// ======================================================================== Azure
const ARM = "https://management.azure.com";
const ARM_HOSTS = /^(management\.azure\.com|login\.microsoftonline\.com)$/;
const AZ_ROLE = { owner: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", userAccessAdmin: "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9" };

export async function assessAzure(ref: string, ctx: AssessCtx): Promise<Finding[]> {
  const { AZURE_TENANT_ID: tenant, AZURE_CLIENT_ID: id, AZURE_CLIENT_SECRET: secret } = ctx.env;
  if (!tenant || !id || !secret || !/^[\w.-]+$/.test(tenant)) return []; // the identity collector already noted missing credentials
  let token: string;
  try {
    const t = await getJson(ctx, `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, ARM_HOSTS, {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", client_id: id, client_secret: secret, scope: `${ARM}/.default` }).toString(),
    });
    token = t.access_token;
  } catch (e) {
    ctx.note(`${ref}: Azure resource posture skipped (${(e as Error).message})`);
    return [];
  }
  const headers = { authorization: `Bearer ${token}`, accept: "application/json" };
  const list = async (path: string): Promise<Json[]> => {
    const out: Json[] = [];
    let url: string | undefined = `${ARM}${path}`;
    for (let page = 0; url && page < 20; page++) {
      const body: Json = await getJson(ctx, url, ARM_HOSTS, { headers });
      out.push(...(body.value ?? []));
      url = body.nextLink;
    }
    return out;
  };

  // Ownership: the credentials' tenant must be the tenant named in scope.
  const tenants = await section(ctx, ref, "Azure tenant identity", () => list("/tenants?api-version=2022-12-01"));
  const want = ref.toLowerCase();
  const mine = (tenants ?? []).some((t) => [t.tenantId, t.defaultDomain, ...(t.domains ?? [])].some((v: unknown) => typeof v === "string" && v.toLowerCase() === want));
  if (!mine) {
    ctx.note(`${ref}: Azure resource posture refused: the AZURE_* credentials do not belong to this tenant`);
    return [];
  }
  const subs = (await section(ctx, ref, "Azure subscriptions", () => list("/subscriptions?api-version=2022-12-01"))) ?? [];
  if (!subs.length) ctx.note(`${ref}: the app registration has no Reader role on any subscription; resource posture not assessed`);

  const pub: string[] = [], net: string[] = [], log: string[] = [], enc: string[] = [], owners: string[] = [];
  for (const sub of subs.slice(0, 10)) {
    const sid = sub.subscriptionId as string;
    const name = (sub.displayName as string) ?? sid;
    const base = `/subscriptions/${sid}/providers`;
    for (const a of (await section(ctx, ref, `storage accounts in ${name}`, () => list(`${base}/Microsoft.Storage/storageAccounts?api-version=2023-01-01`))) ?? []) {
      const p = a.properties ?? {};
      if (p.allowBlobPublicAccess === true) pub.push(`storage account ${a.name} (${name}): public blob access allowed`);
      if (p.supportsHttpsTrafficOnly === false) enc.push(`storage account ${a.name}: HTTP allowed`);
      if (p.minimumTlsVersion && p.minimumTlsVersion !== "TLS1_2" && p.minimumTlsVersion !== "TLS1_3") enc.push(`storage account ${a.name}: minimum ${p.minimumTlsVersion}`);
    }
    for (const g of (await section(ctx, ref, `network security groups in ${name}`, () => list(`${base}/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01`))) ?? []) {
      for (const r of g.properties?.securityRules ?? []) {
        const p = r.properties ?? {};
        const sources = [p.sourceAddressPrefix, ...(p.sourceAddressPrefixes ?? [])].filter(Boolean).map((s: string) => s.toLowerCase());
        if (p.direction !== "Inbound" || p.access !== "Allow" || !sources.some((s: string) => ANY.has(s))) continue;
        const ports = [p.destinationPortRange, ...(p.destinationPortRanges ?? [])].filter(Boolean).flatMap((range: string) => {
          if (range === "*") return ["all ports"];
          const [a, b] = range.split("-").map(Number);
          return exposedPorts(a!, b ?? a!);
        });
        if (ports.length) net.push(`NSG ${g.name} rule ${r.name}: ${[...new Set(ports)].join(", ")} from any address`);
      }
    }
    const diag = await section(ctx, ref, `activity log export in ${name}`, () => list(`/subscriptions/${sid}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview`));
    if (diag && diag.length === 0) log.push(`subscription ${name}: activity log is not exported anywhere`);
    const roles = await section(ctx, ref, `role assignments in ${name}`, () => list(`${base}/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()`));
    for (const ra of roles ?? []) {
      const p = ra.properties ?? {};
      const def = String(p.roleDefinitionId ?? "").split("/").pop();
      if (def === AZ_ROLE.owner || def === AZ_ROLE.userAccessAdmin) owners.push(`${def === AZ_ROLE.owner ? "Owner" : "User Access Administrator"} on ${name}: ${p.principalType ?? "principal"} ${String(p.principalId ?? "").slice(0, 8)}…`);
    }
  }
  const out: Finding[] = [];
  if (pub.length) out.push(F.publicStorage(ref, pub));
  if (net.length) out.push(F.openNetwork(ref, net));
  if (log.length) out.push(F.logging(ref, log));
  if (enc.length) out.push(F.encryption(ref, enc));
  if (owners.length > 3 * Math.max(1, Math.min(subs.length, 10))) out.push(F.adminSprawl(ref, owners));
  return out;
}

// ========================================================================== AWS
const AWS_HOSTS = /(^|\.)amazonaws\.com$/;
const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data).digest();
const sha256 = (data: string) => createHash("sha256").update(data).digest("hex");

/** AWS Signature Version 4 for one request. */
export function signAws(o: { method: string; url: string; body: string; headers: Record<string, string>; service: string; region: string; key: string; secret: string; token?: string; now?: Date }): Record<string, string> {
  const u = new URL(o.url);
  const amz = (o.now ?? new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amz.slice(0, 8);
  const headers: Record<string, string> = { ...o.headers, host: u.host, "x-amz-date": amz };
  if (o.service === "s3") headers["x-amz-content-sha256"] = sha256(o.body); // required by S3 only
  if (o.token) headers["x-amz-security-token"] = o.token;
  const names = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v.trim()]));
  const query = [...u.searchParams.entries()].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).sort().join("&");
  const canonical = [o.method, u.pathname || "/", query, ...names.map((n) => `${n}:${lower[n]}`), "", names.join(";"), sha256(o.body)].join("\n");
  const scope = `${date}/${o.region}/${o.service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amz, scope, sha256(canonical)].join("\n");
  const kSigning = hmac(hmac(hmac(hmac(`AWS4${o.secret}`, date), o.region), o.service), "aws4_request");
  const signature = createHmac("sha256", kSigning).update(toSign).digest("hex");
  return { ...headers, authorization: `AWS4-HMAC-SHA256 Credential=${o.key}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` };
}

/** Minimal XML → object reader for AWS query responses (elements only; repeated tags become arrays). */
export function xml(text: string): Json {
  const tokens = text.replace(/<\?[^>]*\?>/g, "").match(/<[^>]+>|[^<]+/g) ?? [];
  const root: Json = {};
  const stack: { node: Json; name: string; text: string }[] = [{ node: root, name: "", text: "" }];
  for (const t of tokens) {
    if (t.startsWith("</")) {
      const done = stack.pop()!;
      const parent = stack[stack.length - 1]!.node;
      const value = Object.keys(done.node).length ? done.node : done.text.trim();
      if (done.name in parent) parent[done.name] = [].concat(parent[done.name], value as never);
      else parent[done.name] = value;
    } else if (t.startsWith("<")) {
      if (t.endsWith("/>")) continue;
      stack.push({ node: {}, name: t.slice(1, -1).split(/\s/)[0]!, text: "" });
    } else stack[stack.length - 1]!.text += t.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"');
  }
  return root;
}
const arr = <T,>(v: T | T[] | undefined | ""): T[] => (v === undefined || v === "" ? [] : Array.isArray(v) ? v : [v]);

export async function assessAws(ref: string, ctx: AssessCtx): Promise<Finding[]> {
  const { AWS_ACCESS_KEY_ID: key, AWS_SECRET_ACCESS_KEY: secret, AWS_SESSION_TOKEN: token } = ctx.env;
  if (!key || !secret) {
    ctx.note(`cloud assessment of ${ref} skipped: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are not set (use a read-only SecurityAudit role)`);
    return [];
  }
  const regions = (ctx.env.AWS_REGIONS ?? ctx.env.AWS_REGION ?? "ap-southeast-2").split(",").map((r) => r.trim()).filter((r) => /^[a-z]{2}(-[a-z]+)+-\d$/.test(r)).slice(0, 8);
  const send = async (service: string, region: string, url: string, method: string, body: string, headers: Record<string, string>) => {
    if (!AWS_HOSTS.test(new URL(url).hostname)) throw new Error("refused request to a non-AWS host");
    const signed = signAws({ method, url, body, headers, service, region, key, secret, token });
    const res = await ctx.fetchImpl(url, { method, headers: signed, body: method === "GET" ? undefined : body, signal: AbortSignal.timeout(30_000) });
    return { status: res.status, text: await res.text() };
  };
  /** Query-protocol call. Only read actions are allowed through. */
  const awsQuery = async (service: string, region: string, host: string, version: string, action: string, params: Record<string, string> = {}): Promise<Json> => {
    if (!/^(Describe|Get|List)[A-Za-z]+$/.test(action)) throw new Error(`refused non-read AWS action ${action}`);
    const body = new URLSearchParams({ Action: action, Version: version, ...params }).toString();
    const r = await send(service, region, `https://${host}/`, "POST", body, { "content-type": "application/x-www-form-urlencoded; charset=utf-8" });
    if (r.status !== 200) throw new Error(`${service}:${action} returned HTTP ${r.status}`);
    return xml(r.text);
  };

  // Ownership: the credentials must belong to the account named in scope.
  const who = await section(ctx, ref, "AWS caller identity", () => awsQuery("sts", "us-east-1", "sts.amazonaws.com", "2011-06-15", "GetCallerIdentity"));
  const account = who?.GetCallerIdentityResponse?.GetCallerIdentityResult?.Account;
  if (account !== ref) {
    ctx.note(`${ref}: AWS assessment refused: the credentials ${account ? "belong to a different account" : "could not be verified"}`);
    return [];
  }
  const out: Finding[] = [];
  const iam = (action: string, params: Record<string, string> = {}) => awsQuery("iam", "us-east-1", "iam.amazonaws.com", "2010-05-08", action, params);

  // Root account hygiene.
  const summary = await section(ctx, ref, "IAM account summary", () => iam("GetAccountSummary"));
  const map = Object.fromEntries(arr<Json>(summary?.GetAccountSummaryResponse?.GetAccountSummaryResult?.SummaryMap?.entry).map((e) => [e.key, Number(e.value)]));
  const root: string[] = [];
  if (map.AccountMFAEnabled === 0) root.push("root user has no MFA device");
  if (map.AccountAccessKeysPresent === 1) root.push("root user has active access keys");
  if (root.length) out.push(F.root(ref, root));

  // S3 account-level public access block.
  await section(ctx, ref, "S3 public access block", async () => {
    const region = regions[0]!;
    const r = await send("s3", region, `https://${ref}.s3-control.${region}.amazonaws.com/v20180820/configuration/publicAccessBlock`, "GET", "", { "x-amz-account-id": ref });
    if (r.status === 404) return out.push(F.publicStorage(ref, ["account-level S3 Block Public Access is not configured"]));
    if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
    const cfg = xml(r.text).PublicAccessBlockConfiguration ?? {};
    const off = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].filter((k) => cfg[k] !== "true");
    if (off.length) out.push(F.publicStorage(ref, off.map((k) => `account-level S3 ${k} is off`)));
  });

  const net: string[] = [], enc: string[] = [];
  for (const region of regions) {
    const ec2 = (action: string) => awsQuery("ec2", region, `ec2.${region}.amazonaws.com`, "2016-11-15", action);
    const sgs = await section(ctx, ref, `security groups in ${region}`, () => ec2("DescribeSecurityGroups"));
    for (const g of arr<Json>(sgs?.DescribeSecurityGroupsResponse?.securityGroupInfo?.item)) {
      for (const p of arr<Json>(g.ipPermissions?.item)) {
        const open = [...arr<Json>(p.ipRanges?.item).map((r) => r.cidrIp), ...arr<Json>(p.ipv6Ranges?.item).map((r) => r.cidrIpv6)].some((c) => ANY.has(String(c)));
        if (!open) continue;
        const ports = p.ipProtocol === "-1" ? ["all ports"] : exposedPorts(Number(p.fromPort), Number(p.toPort));
        if (ports.length) net.push(`${region} security group ${g.groupId} (${g.groupName}): ${ports.join(", ")} from any address`);
      }
    }
    const ebs = await section(ctx, ref, `EBS default encryption in ${region}`, () => ec2("GetEbsEncryptionByDefault"));
    if (ebs?.GetEbsEncryptionByDefaultResponse?.ebsEncryptionByDefault === "false") enc.push(`${region}: new EBS volumes are not encrypted by default`);
  }
  if (net.length) out.push(F.openNetwork(ref, net));
  if (enc.length) out.push(F.encryption(ref, enc));

  // CloudTrail (JSON protocol; DescribeTrails is a read).
  await section(ctx, ref, "CloudTrail", async () => {
    const region = regions[0]!;
    const r = await send("cloudtrail", region, `https://cloudtrail.${region}.amazonaws.com/`, "POST", "{}", { "content-type": "application/x-amz-json-1.1", "x-amz-target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails" });
    if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
    const trails = (JSON.parse(r.text).trailList ?? []) as Json[];
    if (!trails.length) out.push(F.logging(ref, ["no CloudTrail trail exists"]));
    else if (!trails.some((t) => t.IsMultiRegionTrail)) out.push(F.logging(ref, ["no multi-region CloudTrail trail (activity in other regions is not recorded)"]));
  });

  // CIEM: who holds AdministratorAccess, and which roles trust outside principals.
  const admins = await section(ctx, ref, "administrator entitlements", () => iam("ListEntitiesForPolicy", { PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }));
  const res = admins?.ListEntitiesForPolicyResponse?.ListEntitiesForPolicyResult ?? {};
  const adminEv = [
    ...arr<Json>(res.PolicyUsers?.member).map((u) => `user ${maskIdentity(String(u.UserName))} (direct attachment)`),
    ...arr<Json>(res.PolicyGroups?.member).map((g) => `group ${g.GroupName}`),
    ...arr<Json>(res.PolicyRoles?.member).map((r) => `role ${r.RoleName}`),
  ];
  if (adminEv.length > 3 || adminEv.some((e) => e.startsWith("user "))) out.push(F.adminSprawl(ref, adminEv));

  const trustEv: string[] = [];
  let wildcard = false;
  const roles = await section(ctx, ref, "role trust policies", () => iam("ListRoles", { MaxItems: "200" }));
  for (const role of arr<Json>(roles?.ListRolesResponse?.ListRolesResult?.Roles?.member)) {
    let doc: Json;
    try { doc = JSON.parse(decodeURIComponent(String(role.AssumeRolePolicyDocument))); } catch { continue; }
    for (const st of arr<Json>(doc.Statement)) {
      if (st.Effect !== "Allow") continue;
      for (const p of arr<string>(st.Principal === "*" ? "*" : st.Principal?.AWS)) {
        const acct = /(\d{12})/.exec(p)?.[1];
        if (p === "*") { wildcard = true; trustEv.push(`role ${role.RoleName}: can be assumed by ANY AWS principal${st.Condition ? " (with conditions)" : ""}`); }
        else if (acct && acct !== ref) trustEv.push(`role ${role.RoleName}: trusts account ${acct.slice(0, 4)}…${acct.slice(-2)}${st.Condition ? " (with conditions)" : " (no conditions)"}`);
      }
    }
  }
  if (trustEv.length) out.push(F.trust(ref, trustEv, wildcard ? "critical" : "medium"));

  // Long-lived access keys (non-human and human).
  const stale: string[] = [];
  const users = await section(ctx, ref, "access key age", () => iam("ListUsers", { MaxItems: "100" }));
  for (const u of arr<Json>(users?.ListUsersResponse?.ListUsersResult?.Users?.member).slice(0, 50)) {
    const keys = await section(ctx, ref, "access keys", () => iam("ListAccessKeys", { UserName: String(u.UserName) }));
    for (const k of arr<Json>(keys?.ListAccessKeysResponse?.ListAccessKeysResult?.AccessKeyMetadata?.member)) {
      const days = Math.floor((Date.now() - Date.parse(String(k.CreateDate))) / 86_400_000);
      if (k.Status === "Active" && days > 90) stale.push(`${maskIdentity(String(u.UserName))}: key ${String(k.AccessKeyId).slice(0, 4)}*** is ${days} days old`);
    }
  }
  if (stale.length) out.push(F.keyAge(ref, stale));
  return out;
}

// ========================================================================== GCP
const GCP_HOSTS = /(^|\.)googleapis\.com$/;

async function gcpToken(ctx: AssessCtx): Promise<string | null> {
  const raw = ctx.env.GCP_SERVICE_ACCOUNT_JSON ?? (ctx.env.GOOGLE_APPLICATION_CREDENTIALS ? readFileSync(ctx.env.GOOGLE_APPLICATION_CREDENTIALS, "utf8") : "");
  if (!raw) return null;
  const sa = JSON.parse(raw) as { client_email: string; private_key: string };
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const unsigned = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/cloud-platform.read-only", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 600 })}`;
  const jwt = `${unsigned}.${createSign("RSA-SHA256").update(unsigned).sign(sa.private_key, "base64url")}`;
  const t = await getJson(ctx, "https://oauth2.googleapis.com/token", GCP_HOSTS, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }).toString(),
  });
  return t.access_token as string;
}

export async function assessGcp(ref: string, ctx: AssessCtx, tokenOverride?: string): Promise<Finding[]> {
  if (!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(ref)) {
    ctx.note(`${ref}: not a valid GCP project id`);
    return [];
  }
  let token: string | null;
  try {
    token = tokenOverride ?? (await gcpToken(ctx));
  } catch (e) {
    ctx.note(`${ref}: GCP assessment skipped (${(e as Error).message})`);
    return [];
  }
  if (!token) {
    ctx.note(`cloud assessment of ${ref} skipped: GCP_SERVICE_ACCOUNT_JSON (or GOOGLE_APPLICATION_CREDENTIALS) is not set (use a read-only securityReviewer service account)`);
    return [];
  }
  const headers = { authorization: `Bearer ${token}`, accept: "application/json" };
  const get = (url: string) => getJson(ctx, url, GCP_HOSTS, { headers });

  // Ownership: the service account must be able to read the project named in scope.
  const project = await section(ctx, ref, "GCP project access", () => get(`https://cloudresourcemanager.googleapis.com/v1/projects/${ref}`));
  if (project?.projectId !== ref) {
    ctx.note(`${ref}: GCP assessment refused: the service account cannot read this project`);
    return [];
  }
  const out: Finding[] = [];
  const PUBLIC = new Set(["allUsers", "allAuthenticatedUsers"]);

  const buckets = await section(ctx, ref, "storage buckets", () => get(`https://storage.googleapis.com/storage/v1/b?project=${ref}&maxResults=200`));
  const pub: string[] = [];
  for (const b of ((buckets?.items ?? []) as Json[]).slice(0, 50)) {
    const iam = await section(ctx, ref, `bucket ${b.name} access policy`, () => get(`https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(b.name)}/iam`));
    const open = ((iam?.bindings ?? []) as Json[]).filter((x) => (x.members ?? []).some((m: string) => PUBLIC.has(m))).map((x) => x.role);
    if (open.length) pub.push(`bucket ${b.name}: ${open.join(", ")} granted to everyone`);
  }
  if (pub.length) out.push(F.publicStorage(ref, pub));

  const fw = await section(ctx, ref, "firewall rules", () => get(`https://compute.googleapis.com/compute/v1/projects/${ref}/global/firewalls`));
  const net: string[] = [];
  for (const r of (fw?.items ?? []) as Json[]) {
    if (r.direction !== "INGRESS" || r.disabled || !(r.sourceRanges ?? []).some((s: string) => ANY.has(s))) continue;
    const ports = ((r.allowed ?? []) as Json[]).flatMap((a) => {
      if (a.IPProtocol === "all" || (a.IPProtocol === "tcp" && !a.ports)) return ["all ports"];
      return ((a.ports ?? []) as string[]).flatMap((p) => { const [x, y] = p.split("-").map(Number); return exposedPorts(x!, y ?? x!); });
    });
    if (ports.length) net.push(`firewall rule ${r.name}: ${[...new Set(ports)].join(", ")} from any address`);
  }
  if (net.length) out.push(F.openNetwork(ref, net));

  const policy = await section(ctx, ref, "project IAM policy", () => getJson(ctx, `https://cloudresourcemanager.googleapis.com/v1/projects/${ref}:getIamPolicy`, GCP_HOSTS, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: "{}" }));
  if (policy) {
    if (!(policy.auditConfigs ?? []).length) out.push(F.logging(ref, ["no Data Access audit logs are enabled for this project"]));
    const owners: string[] = [], outside: string[] = [];
    let everyone = false;
    for (const b of (policy.bindings ?? []) as Json[]) {
      for (const m of (b.members ?? []) as string[]) {
        if (PUBLIC.has(m)) { everyone = true; outside.push(`${b.role} granted to ${m}`); }
        else if (b.role === "roles/owner" || b.role === "roles/editor") {
          const [kind, id = ""] = m.split(":");
          owners.push(`${b.role} → ${kind} ${maskIdentity(id)}`);
          if (kind === "user" && /@(gmail|outlook|hotmail|yahoo)\./i.test(id)) outside.push(`${b.role} granted to a personal account (${maskIdentity(id)})`);
        }
      }
    }
    if (owners.length > 3) out.push(F.adminSprawl(ref, owners));
    if (outside.length) out.push(F.trust(ref, outside, everyone ? "critical" : "high"));
  }
  return out;
}
