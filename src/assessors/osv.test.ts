import { test } from "node:test";
import assert from "node:assert/strict";
import { queryOsv } from "./osv";
import { defaultCtx } from "./context";

const json = (v: unknown) => new Response(JSON.stringify(v), { status: 200, headers: { "content-type": "application/json" } });

test("OSV hits carry the first fixed version above the installed one, for that package only", async () => {
  const ctx = defaultCtx({
    fetchImpl: async (url) => {
      if (String(url).endsWith("/querybatch")) return json({ results: [{ vulns: [{ id: "GHSA-xvch-5gv4-984h" }] }] });
      return json({
        aliases: ["CVE-2021-44906"], summary: "Prototype Pollution in minimist", database_specific: { severity: "CRITICAL" },
        affected: [
          { package: { name: "minimist", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.2.4" }] }] },
          { package: { name: "minimist", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.6" }] }] },
          { package: { name: "other-pkg", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] },
        ],
      });
    },
  });
  const hits = await queryOsv([{ name: "minimist", version: "1.2.0", ecosystem: "npm" }], ctx);
  assert.equal(hits?.[0]?.fixed, "1.2.6");
});

test("no fixed version is reported when OSV lists none", async () => {
  const ctx = defaultCtx({
    fetchImpl: async (url) =>
      String(url).endsWith("/querybatch")
        ? json({ results: [{ vulns: [{ id: "GHSA-1" }] }] })
        : json({ aliases: [], affected: [{ package: { name: "pkg", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] }),
  });
  const hits = await queryOsv([{ name: "pkg", version: "1.0.0", ecosystem: "npm" }], ctx);
  assert.equal(hits?.[0]?.fixed, undefined);
});
