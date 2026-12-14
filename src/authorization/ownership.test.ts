import { test } from "node:test";
import assert from "node:assert/strict";
import {
  assertPublicDomain,
  buildDomainManifest,
  challengeFor,
  hasChallengeRecord,
  isPublicIp,
  normalizeDomain,
  revalidateDomainScope,
} from "./ownership";
import { parseScope } from "./loadScope";

const SECRET = "x".repeat(40);
const txt = (records: string[][]) => async () => records;
const addrs = (...a: string[]) => async () => a.map((address) => ({ address }));

test("normalizeDomain accepts URLs and rejects IPs, internal names and junk", () => {
  assert.equal(normalizeDomain("https://WWW.Example.com.au/login?x=1"), "www.example.com.au");
  assert.equal(normalizeDomain("georgemridun.dev."), "georgemridun.dev");
  for (const bad of ["10.0.0.1", "http://127.0.0.1", "[::1]", "localhost", "intranet", "app.internal", "acme.test", "-bad.com", "a..com", "x.example"]) {
    assert.throws(() => normalizeDomain(bad), bad);
  }
});

test("challenge tokens are bound to tenant and domain", () => {
  const a = challengeFor("t1", "example.org", SECRET).value;
  assert.match(a, /^secrecon-verify=[\w-]{32}$/);
  assert.notEqual(a, challengeFor("t2", "example.org", SECRET).value);
  assert.notEqual(a, challengeFor("t1", "example.net", SECRET).value);
  assert.equal(challengeFor("t1", "example.org", SECRET).recordName, "_secrecon-challenge.example.org");
});

test("TXT check: exact value required, chunked records joined, another tenant's token rejected", async () => {
  const v = challengeFor("t1", "example.org", SECRET).value;
  assert.equal(await hasChallengeRecord("t1", "example.org", txt([["other"], [v.slice(0, 10), v.slice(10)]]), SECRET), true);
  assert.equal(await hasChallengeRecord("t1", "example.org", txt([[challengeFor("t2", "example.org", SECRET).value]]), SECRET), false);
  assert.equal(await hasChallengeRecord("t1", "example.org", async () => { throw new Error("ENODATA"); }, SECRET), false);
});

test("isPublicIp blocks private, loopback, link-local, metadata, CGNAT, ULA and mapped forms", () => {
  for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.169.254", "172.20.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::10.0.0.1", "2001:db8::1", "224.0.0.1"]) {
    assert.equal(isPublicIp(ip), false, ip);
  }
  for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) assert.equal(isPublicIp(ip), true, ip);
});

test("assertPublicDomain refuses if ANY address is internal", async () => {
  assert.deepEqual(await assertPublicDomain("example.org", addrs("93.184.215.14")), ["93.184.215.14"]);
  await assert.rejects(assertPublicDomain("example.org", addrs("93.184.215.14", "10.0.0.5")), /non-public/);
});

test("generated manifest passes the normal validator and is read-only", () => {
  const m = buildDomainManifest("t1", "example.org", { owner: "Acme Pty Ltd", signatory: "Jo Citizen", accepted: true });
  const scope = parseScope(m);
  assert.equal(scope.manifest.policy.allowValidation, false);
  assert.equal(scope.isLabOnly("https://example.org"), false);
  assert.doesNotThrow(() => scope.assertInScope("https://example.org"));
  assert.throws(() => scope.assertInScope("https://not-mine.org"));
  assert.throws(() => buildDomainManifest("t1", "example.org", { owner: "Acme", signatory: "Jo", accepted: false }));
});

test("revalidate stops scans when the record is gone or DNS points inside", async () => {
  const m = buildDomainManifest("t1", "example.org", { owner: "Acme", signatory: "Jo", accepted: true });
  const good = txt([[challengeFor("t1", "example.org", SECRET).value]]);
  await revalidateDomainScope("t1", m, { resolveTxt: good, lookup: addrs("93.184.215.14"), secret: SECRET });
  await assert.rejects(revalidateDomainScope("t1", m, { resolveTxt: txt([]), lookup: addrs("93.184.215.14"), secret: SECRET }), /missing/);
  await assert.rejects(revalidateDomainScope("t1", m, { resolveTxt: good, lookup: addrs("127.0.0.1"), secret: SECRET }), /non-public/);
  await assert.rejects(revalidateDomainScope("t1", { ...m, policy: { ...m.policy, allowValidation: true } }, { resolveTxt: good, lookup: addrs("93.184.215.14"), secret: SECRET }), /read-only/);
});

test("assertAssetsVerified: loopback and labOnly .test pass; public hosts need the TXT record, labOnly or not", async () => {
  const { assertAssetsVerified } = await import("./ownership");
  const base = buildDomainManifest("t1", "example.org", { owner: "Acme", signatory: "Jo", accepted: true });
  const mk = (assets: unknown[]) => ({ ...base, scopeId: "handwritten", assets }) as typeof base;
  const noTxt = { resolveTxt: txt([]), lookup: addrs("93.184.215.14"), secret: SECRET };

  await assertAssetsVerified("t1", mk([
    { kind: "ai", type: "llm_endpoint", value: "http://localhost:8099/chat", labOnly: true },
    { kind: "surface", type: "domain", value: "acme.test", labOnly: true },
  ]), noTxt);

  await assert.rejects(assertAssetsVerified("t1", mk([{ kind: "ai", type: "llm_endpoint", value: "https://chat.example.org/api", labOnly: true }]), noTxt), /not verified/);
  await assert.rejects(assertAssetsVerified("t1", mk([{ kind: "surface", type: "domain", value: "acme.test", labOnly: false }]), noTxt), /reserved/);
  await assert.rejects(assertAssetsVerified("t1", mk([{ kind: "surface", type: "host", value: "https://203.0.113.9", labOnly: false }]), noTxt), /domain name/);

  // record on the parent domain covers a subdomain endpoint; it must still resolve publicly
  const parent = async (name: string) => (name === "_secrecon-challenge.example.org" ? [[challengeFor("t1", "example.org", SECRET).value]] : []);
  const ai = mk([{ kind: "ai", type: "llm_endpoint", value: "https://chat.example.org/api", labOnly: true }]);
  await assertAssetsVerified("t1", ai, { resolveTxt: parent, lookup: addrs("93.184.215.14"), secret: SECRET });
  await assert.rejects(assertAssetsVerified("t1", ai, { resolveTxt: parent, lookup: addrs("10.0.0.8"), secret: SECRET }), /non-public/);
});
