import { test } from "node:test";
import assert from "node:assert/strict";
import { emailSecurityFindings } from "./emailSecurity";
import { defaultCtx } from "./context";

const ctxFor = (txt: Record<string, string[]>, mx = true) =>
  defaultCtx({
    dns: {
      resolveTxt: async (name) => { if (!(name in txt)) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" }); return txt[name]!.map((r) => [r]); },
      resolveMx: async () => { if (!mx) throw new Error("ENODATA"); return [{ exchange: "mx.example.org" }]; },
    },
  });
const ids = async (txt: Record<string, string[]>, mx = true) => (await emailSecurityFindings("example.org", ctxFor(txt, mx))).map((f) => `${f.checkId}:${f.severity}`);

test("a hardened domain produces no email findings", async () => {
  assert.deepEqual(await ids({
    "example.org": ["v=spf1 include:_spf.google.com -all"],
    "_dmarc.example.org": ["v=DMARC1; p=reject; rua=mailto:d@example.org"],
    "google._domainkey.example.org": ["v=DKIM1; k=rsa; p=MIIB"],
  }), []);
});

test("missing SPF and DMARC are flagged on a mail-enabled domain", async () => {
  const out = await ids({ "example.org": ["some-other-verification=1"] });
  assert.ok(out.includes("dns.spf.missing:medium"));
  assert.ok(out.includes("dns.dmarc.missing:medium"));
  assert.ok(out.includes("dns.dkim.not_found:low"));
});

test("permissive SPF (+all) is high; soft/neutral is low; DMARC p=none is low", async () => {
  assert.ok((await ids({ "example.org": ["v=spf1 +all"], "_dmarc.example.org": ["v=DMARC1; p=reject"] })).includes("dns.spf.permissive:high"));
  assert.ok((await ids({ "example.org": ["v=spf1 include:x ~all"], "_dmarc.example.org": ["v=DMARC1; p=none"] })).includes("dns.dmarc.monitor_only:low"));
  assert.ok((await ids({ "example.org": ["v=spf1 include:x ?all"], "_dmarc.example.org": ["v=DMARC1; p=reject"] })).includes("dns.spf.weak:low"));
});

test("a domain with no MX is still spoofable: missing SPF/DMARC reported, DKIM not expected", async () => {
  const out = await ids({}, false);
  assert.ok(out.includes("dns.spf.missing:low"));
  assert.ok(out.includes("dns.dmarc.missing:low"));
  assert.ok(!out.some((x) => x.startsWith("dns.dkim")));
});
