import { test } from "node:test";
import assert from "node:assert/strict";
import { assessAws, assessAzure, assessGcp, signAws, xml } from "./cspm";
import { defaultCtx } from "./context";

test("SigV4 matches AWS's published example signature", () => {
  const h = signAws({
    method: "GET", url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", body: "",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    service: "iam", region: "us-east-1", key: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", now: new Date("2015-08-30T12:36:00Z"),
  });
  assert.match(h.authorization!, /Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7$/);
});

test("xml reader: nested elements, repeated tags become arrays", () => {
  const o = xml("<?xml version='1.0'?><R><a><item><x>1</x></item><item><x>2</x></item></a><b>t &amp; u</b></R>");
  assert.deepEqual(o.R.a.item.map((i: { x: string }) => i.x), ["1", "2"]);
  assert.equal(o.R.b, "t & u");
});

// ---------------------------------------------------------------- AWS
function awsCtx(account: string, calls: string[], notes: string[]) {
  const policy = encodeURIComponent(JSON.stringify({ Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::999988887777:root" } }, { Effect: "Allow", Principal: "*" }] }));
  const old = new Date(Date.now() - 200 * 86_400_000).toISOString();
  const xmlFor: Record<string, string> = {
    GetCallerIdentity: `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>${account}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
    GetAccountSummary: "<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>",
    DescribeSecurityGroups: "<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId><groupName>web</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item><item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>",
    GetEbsEncryptionByDefault: "<GetEbsEncryptionByDefaultResponse><ebsEncryptionByDefault>false</ebsEncryptionByDefault></GetEbsEncryptionByDefaultResponse>",
    ListEntitiesForPolicy: "<ListEntitiesForPolicyResponse><ListEntitiesForPolicyResult><PolicyUsers><member><UserName>alice</UserName></member></PolicyUsers><PolicyRoles><member><RoleName>Admin</RoleName></member></PolicyRoles></ListEntitiesForPolicyResult></ListEntitiesForPolicyResponse>",
    ListRoles: `<ListRolesResponse><ListRolesResult><Roles><member><RoleName>Vendor</RoleName><AssumeRolePolicyDocument>${policy}</AssumeRolePolicyDocument></member></Roles></ListRolesResult></ListRolesResponse>`,
    ListUsers: "<ListUsersResponse><ListUsersResult><Users><member><UserName>ci-deploy</UserName></member></Users></ListUsersResult></ListUsersResponse>",
    ListAccessKeys: `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>AKIAABCDEFGHIJKLMNOP</AccessKeyId><Status>Active</Status><CreateDate>${old}</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`,
  };
  return defaultCtx({
    env: { AWS_ACCESS_KEY_ID: "AKIDEXAMPLE", AWS_SECRET_ACCESS_KEY: "secret", AWS_REGION: "ap-southeast-2" },
    note: (n) => notes.push(n),
    fetchImpl: async (url, init) => {
      const host = new URL(url).hostname;
      assert.ok(host.endsWith("amazonaws.com"), host);
      if (host.includes("s3-control")) { calls.push("s3control:GetPublicAccessBlock"); return new Response("<Error/>", { status: 404 }); }
      if (host.startsWith("cloudtrail")) { calls.push("cloudtrail:DescribeTrails"); return new Response(JSON.stringify({ trailList: [] })); }
      const action = new URLSearchParams(String(init?.body)).get("Action")!;
      calls.push(action);
      return new Response(xmlFor[action] ?? "<x/>", { status: xmlFor[action] ? 200 : 403 });
    },
  });
}

test("AWS: finds root, public storage, open SSH, logging, encryption, admin, trust and stale-key gaps; read actions only", async () => {
  const calls: string[] = [], notes: string[] = [];
  const out = await assessAws("123456789012", awsCtx("123456789012", calls, notes));
  assert.deepEqual(out.map((f) => f.checkId).sort(), [
    "cloud.ciem.admin_sprawl", "cloud.ciem.external_trust", "cloud.cspm.encryption_weak", "cloud.cspm.logging_disabled",
    "cloud.cspm.network_open", "cloud.cspm.root_account", "cloud.cspm.storage_public", "identity.nhi.stale_keys",
  ]);
  const net = out.find((f) => f.checkId === "cloud.cspm.network_open")!;
  assert.equal(net.evidence.length, 1); // 22 is flagged, 443 is not
  assert.equal(out.find((f) => f.checkId === "cloud.ciem.external_trust")!.severity, "critical");
  const text = JSON.stringify(out);
  assert.ok(!text.includes("AKIAABCDEFGHIJKLMNOP") && !text.includes("999988887777") && !text.includes("alice"));
  assert.ok(calls.every((c) => /^(Describe|Get|List)|:(Describe|Get)/.test(c)), calls.join(","));
});

test("AWS: refuses when the credentials belong to a different account", async () => {
  const calls: string[] = [], notes: string[] = [];
  assert.deepEqual(await assessAws("123456789012", awsCtx("000000000000", calls, notes)), []);
  assert.deepEqual(calls, ["GetCallerIdentity"]);
  assert.ok(notes.some((n) => n.includes("different account")));
});

// ---------------------------------------------------------------- Azure
function azureCtx(tenantDomain: string, methods: string[], notes: string[]) {
  const sub = "/subscriptions/s1/providers";
  const routes: [string, object][] = [
    ["/tenants?", { value: [{ tenantId: "t-1", defaultDomain: tenantDomain, domains: [tenantDomain] }] }],
    ["/subscriptions?", { value: [{ subscriptionId: "s1", displayName: "Prod" }] }],
    [`${sub}/Microsoft.Storage/storageAccounts`, { value: [{ name: "publicdata", properties: { allowBlobPublicAccess: true, supportsHttpsTrafficOnly: false, minimumTlsVersion: "TLS1_0" } }] }],
    [`${sub}/Microsoft.Network/networkSecurityGroups`, { value: [{ name: "nsg1", properties: { securityRules: [
      { name: "rdp", properties: { direction: "Inbound", access: "Allow", sourceAddressPrefix: "*", destinationPortRange: "3389" } },
      { name: "web", properties: { direction: "Inbound", access: "Allow", sourceAddressPrefix: "Internet", destinationPortRange: "443" } },
      { name: "vpn", properties: { direction: "Inbound", access: "Allow", sourceAddressPrefix: "10.0.0.0/8", destinationPortRange: "22" } },
    ] } }] }],
    ["/Microsoft.Insights/diagnosticSettings", { value: [] }],
    [`${sub}/Microsoft.Authorization/roleAssignments`, { value: Array.from({ length: 5 }, (_, i) => ({ properties: { roleDefinitionId: "/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", principalType: "User", principalId: `aaaaaaaa-000${i}` } })) }],
  ];
  return defaultCtx({
    env: { AZURE_TENANT_ID: "t-1", AZURE_CLIENT_ID: "c", AZURE_CLIENT_SECRET: "s" },
    note: (n) => notes.push(n),
    fetchImpl: async (url, init) => {
      const u = new URL(url);
      if (u.hostname === "login.microsoftonline.com") return new Response(JSON.stringify({ access_token: "tok" }));
      assert.equal(u.hostname, "management.azure.com");
      methods.push(init?.method ?? "GET");
      const hit = routes.find(([p]) => (u.pathname + u.search).includes(p));
      return hit ? new Response(JSON.stringify(hit[1])) : new Response("{}", { status: 404 });
    },
  });
}

test("Azure: public storage, open RDP, missing log export, weak transport, owner sprawl; GET only", async () => {
  const methods: string[] = [], notes: string[] = [];
  const out = await assessAzure("contoso.onmicrosoft.com", azureCtx("contoso.onmicrosoft.com", methods, notes));
  assert.deepEqual(out.map((f) => f.checkId).sort(), ["cloud.ciem.admin_sprawl", "cloud.cspm.encryption_weak", "cloud.cspm.logging_disabled", "cloud.cspm.network_open", "cloud.cspm.storage_public"]);
  assert.equal(out.find((f) => f.checkId === "cloud.cspm.network_open")!.evidence.length, 1); // only the RDP rule
  assert.ok(methods.every((m) => m === "GET"));
});

test("Azure: refuses when the credentials' tenant is not the tenant in scope", async () => {
  const notes: string[] = [];
  assert.deepEqual(await assessAzure("victim.onmicrosoft.com", azureCtx("contoso.onmicrosoft.com", [], notes)), []);
  assert.ok(notes.some((n) => n.includes("do not belong to this tenant")));
});

// ---------------------------------------------------------------- GCP
function gcpCtx(readable: boolean, notes: string[]) {
  return defaultCtx({
    env: {},
    note: (n) => notes.push(n),
    fetchImpl: async (url, init) => {
      const u = new URL(url);
      assert.ok(u.hostname.endsWith("googleapis.com"));
      const p = u.pathname;
      if (p.endsWith(":getIamPolicy")) {
        assert.equal(init?.method, "POST");
        return new Response(JSON.stringify({ bindings: [{ role: "roles/owner", members: ["user:a@corp.example", "user:b@gmail.com", "serviceAccount:x@p.iam.gserviceaccount.com", "user:c@corp.example"] }, { role: "roles/viewer", members: ["allUsers"] }] }));
      }
      assert.equal(init?.method ?? "GET", "GET");
      if (p === "/v1/projects/my-project-1") return readable ? new Response(JSON.stringify({ projectId: "my-project-1" })) : new Response("{}", { status: 403 });
      if (p === "/storage/v1/b") return new Response(JSON.stringify({ items: [{ name: "open-bucket" }, { name: "closed-bucket" }] }));
      if (p === "/storage/v1/b/open-bucket/iam") return new Response(JSON.stringify({ bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] }));
      if (p === "/storage/v1/b/closed-bucket/iam") return new Response(JSON.stringify({ bindings: [{ role: "roles/storage.admin", members: ["user:a@corp.example"] }] }));
      if (p.endsWith("/global/firewalls")) return new Response(JSON.stringify({ items: [{ name: "allow-db", direction: "INGRESS", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp", ports: ["5000-6000"] }] }, { name: "off", direction: "INGRESS", disabled: true, sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "all" }] }] }));
      return new Response("{}", { status: 404 });
    },
  });
}

test("GCP: public bucket, open database port, no audit logs, owner sprawl, outside access; emails masked", async () => {
  const notes: string[] = [];
  const out = await assessGcp("my-project-1", gcpCtx(true, notes), "tok");
  assert.deepEqual(out.map((f) => f.checkId).sort(), ["cloud.ciem.admin_sprawl", "cloud.ciem.external_trust", "cloud.cspm.logging_disabled", "cloud.cspm.network_open", "cloud.cspm.storage_public"]);
  assert.deepEqual(out.find((f) => f.checkId === "cloud.cspm.storage_public")!.evidence.length, 1);
  assert.match(out.find((f) => f.checkId === "cloud.cspm.network_open")!.evidence[0]!, /5432\/PostgreSQL/);
  assert.ok(!JSON.stringify(out).includes("b@gmail.com"));
});

test("GCP: refuses a project the service account cannot read", async () => {
  const notes: string[] = [];
  assert.deepEqual(await assessGcp("my-project-1", gcpCtx(false, notes), "tok"), []);
  assert.ok(notes.some((n) => n.includes("refused")));
});
