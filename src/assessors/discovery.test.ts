import { test } from "node:test";
import assert from "node:assert/strict";
import { discoveryAssessor } from "./discovery";
import { defaultCtx } from "./context";
import { parseScope } from "../authorization/loadScope";

const scope = (root: string, extra: object[] = []) => parseScope({
  version: 1, scopeId: "disc-test",
  attestation: { owner: "Test Co", signatory: "Tester", statement: "I own or am authorised to assess every asset here.", signedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 86400_000).toISOString() },
  policy: { approvers: ["Tester"] },
  assets: [{ kind: "surface", type: "domain", value: root }, ...extra],
});

function ctxFor(root: string, crt: string[], dnsNames: string[], calls: string[] = []) {
  return defaultCtx({
    env: {},
    fetchImpl: async (url) => {
      calls.push(String(url));
      if (String(url).startsWith("https://crt.sh/")) return new Response(JSON.stringify(crt.map((n) => ({ name_value: n }))), { status: 200 });
      throw new Error("unexpected request: " + url);
    },
    resolve: async (name, rr) => {
      calls.push(`dns:${name}`);
      if (rr === "A" && dnsNames.includes(name)) return ["203.0.113.10"];
      throw new Error("ENOTFOUND");
    },
  });
}

test("lists unlisted subdomains from certificate logs and common names, as candidates", async () => {
  const root = "disco-one.org";
  const s = scope(root, [{ kind: "surface", type: "host", value: `https://www.${root}` }]);
  const out = await discoveryAssessor(s.manifest.assets[0]!, s, ctxFor(root, [`shop.${root}\n*.${root}`, `old.${root}`, "evil.other.org"], [`shop.${root}`, `www.${root}`, `vpn.${root}`]));
  const names = out.map((f) => f.title.replace("Unlisted asset: ", "")).sort();
  assert.deepEqual(names, [`old.${root}`, `shop.${root}`, `vpn.${root}`]); // www is already in scope; other.org is not under the root
  assert.ok(out.every((f) => f.candidate === true && f.severity === "info" && f.assetRef === root));
});

test("never connects to a discovered host: only crt.sh and DNS are contacted", async () => {
  const root = "disco-two.org";
  const calls: string[] = [];
  const s = scope(root);
  await discoveryAssessor(s.manifest.assets[0]!, s, ctxFor(root, [`api.${root}`], [`api.${root}`], calls));
  const http = calls.filter((c) => !c.startsWith("dns:"));
  assert.equal(http.length, 1);
  assert.ok(http[0]!.startsWith("https://crt.sh/"));
});

test("wildcard DNS disables common-name guessing", async () => {
  const root = "disco-three.org";
  const s = scope(root);
  const ctx = defaultCtx({ env: {}, fetchImpl: async () => new Response("[]", { status: 200 }), resolve: async (_n, rr) => { if (rr === "A") return ["203.0.113.1"]; throw new Error("x"); } });
  assert.deepEqual(await discoveryAssessor(s.manifest.assets[0]!, s, ctx), []);
});

test("skips labOnly and non-domain assets", async () => {
  const s = scope("disco-four.org", [{ kind: "surface", type: "host", value: "https://disco-four.org" }]);
  const ctx = defaultCtx({ fetchImpl: async () => { throw new Error("must not be called"); }, resolve: async () => { throw new Error("must not be called"); } });
  assert.deepEqual(await discoveryAssessor(s.manifest.assets[1]!, s, ctx), []);
});
