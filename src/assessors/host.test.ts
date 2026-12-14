import { test } from "node:test";
import assert from "node:assert/strict";
import { hostAuditAssessor, hostFindings, parseOsRelease, parseSshd, parseListening, HOST_PROBES } from "./host";
import { defaultCtx } from "./context";
import type { LoadedScope } from "../authorization/loadScope";
import type { Asset } from "../authorization/scope.schema";

function scopeWith(policy: Partial<{ allowValidation: boolean }> = {}): LoadedScope {
  return { manifest: { policy: { allowValidation: true, ...policy } }, assertInScope: () => {} } as unknown as LoadedScope;
}
const sshAsset = (over: Partial<Asset> = {}): Asset =>
  ({ kind: "surface", type: "host", value: "host.example.org", labOnly: true, owned: true, ssh: { userEnv: "H_USER", port: 22 }, ...over }) as Asset;

test("parsers read os-release, sshd policy and listening ports", () => {
  assert.deepEqual(parseOsRelease('ID=ubuntu\nVERSION_ID="18.04"\nPRETTY_NAME="Ubuntu 18.04.6 LTS"'), { id: "ubuntu", version: "18.04", pretty: "Ubuntu 18.04.6 LTS" });
  assert.deepEqual(parseSshd("permitrootlogin yes\npasswordauthentication yes"), { rootLogin: "yes", passwordAuth: "yes" });
  assert.deepEqual(parseSshd("PermitRootLogin prohibit-password\nPasswordAuthentication no"), { rootLogin: "prohibit-password", passwordAuth: "no" });
  assert.deepEqual(parseListening("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:443 [::]:*"), [22, 443]);
});

test("hostFindings flags EOL OS, root login and password auth; stays quiet on a hardened host", () => {
  const bad = hostFindings("h", {
    os: 'ID=ubuntu\nVERSION_ID="18.04"\nPRETTY_NAME="Ubuntu 18.04"',
    sshd: "permitrootlogin yes\npasswordauthentication yes",
    listening: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
  }).map((f) => f.checkId);
  assert.ok(bad.includes("host.os_eol") && bad.includes("host.ssh.root_login") && bad.includes("host.ssh.password_auth"));

  const good = hostFindings("h", {
    os: 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"',
    sshd: "permitrootlogin no\npasswordauthentication no",
  }).map((f) => f.checkId);
  assert.ok(!good.some((c) => c.startsWith("host.os_eol") || c.startsWith("host.ssh.")));
});

test("the assessor refuses a non-labOnly host whose ownership is not verified, and never connects", async () => {
  let ran = false;
  const ctx = defaultCtx({ env: { H_USER: "ops" }, ownsHost: async () => false, run: async () => { ran = true; return { code: 0, stdout: "" }; } });
  const findings = await hostAuditAssessor(sshAsset({ labOnly: false }), scopeWith(), ctx);
  assert.deepEqual(findings, []);
  assert.equal(ran, false); // the ownership gate blocks before any ssh call
});

test("the assessor runs the fixed read-only probes over ssh and turns their output into findings", async () => {
  const calls: string[] = [];
  const outputs: Record<string, string> = {
    [HOST_PROBES.os]: 'ID=debian\nVERSION_ID="10"\nPRETTY_NAME="Debian GNU/Linux 10"',
    [HOST_PROBES.kernel]: "4.19.0-21-amd64",
    [HOST_PROBES.sshd]: "permitrootlogin yes\npasswordauthentication no",
    [HOST_PROBES.listening]: "LISTEN 0 128 0.0.0.0:22 *\nLISTEN 0 128 0.0.0.0:5432 *",
  };
  const ctx = defaultCtx({
    env: { H_USER: "ops" }, ownsHost: async () => true,
    run: async (_bin, args) => { const cmd = args[args.length - 1]!; calls.push(cmd); return { code: 0, stdout: outputs[cmd] ?? "" }; },
  });
  const findings = await hostAuditAssessor(sshAsset({ labOnly: true }), scopeWith(), ctx);
  // Only the fixed probe commands were ever sent to the remote shell.
  assert.deepEqual([...calls].sort(), Object.values(HOST_PROBES).sort());
  const ids = findings.map((f) => f.checkId);
  assert.ok(ids.includes("host.os_eol") && ids.includes("host.ssh.root_login") && ids.includes("host.listening_services"));
  assert.ok(!ids.includes("host.ssh.password_auth")); // password auth was off
});
