import { test } from "node:test";
import assert from "node:assert/strict";
import { surfaceAssessor, sameOriginLinks } from "./surface";
import { defaultCtx } from "./context";
import type { LoadedScope } from "../authorization/loadScope";
import type { Asset } from "../authorization/scope.schema";

/** A LoadedScope stub: in-scope passes, policy carries only what these tests read. */
function scopeWith(policy: Partial<{ allowValidation: boolean }> = {}): LoadedScope {
  return {
    manifest: { policy: { allowValidation: false, ...policy } },
    assertInScope: () => {},
  } as unknown as LoadedScope;
}

const hostAsset = (over: Partial<Asset> = {}): Asset =>
  ({ kind: "surface", type: "host", value: "https://app.example.org", labOnly: false, owned: true, ...over }) as Asset;

/** A fetch that records the headers it was called with and returns a response with given headers. */
function recordingFetch(respHeaders: Record<string, string>) {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const impl = async (url: string, init?: RequestInit) => {
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries((init?.headers ?? {}) as Record<string, string>)) headers[k] = v;
    calls.push({ url, headers });
    return new Response("", { status: 200, headers: respHeaders });
  };
  return { impl, calls };
}

test("anonymous scan sends no credential and flags missing security headers", async () => {
  const { impl, calls } = recordingFetch({}); // no headers at all
  const findings = await surfaceAssessor(hostAsset({ owned: true }), scopeWith(), defaultCtx({ fetchImpl: impl as never, ownsHost: async () => true }));
  assert.ok(calls.every((c) => !("Authorization" in c.headers)));
  assert.ok(findings.some((f) => f.checkId === "web.security_headers.missing"));
});

test("authenticated scan injects the attested header and runs the behind-login cacheability check", async () => {
  const { impl, calls } = recordingFetch({ "set-cookie": "s=1; Secure; HttpOnly; SameSite=Lax" }); // no cache-control header
  const asset = hostAsset({ labOnly: true, auth: { header: "Authorization", valueEnv: "APP_TOKEN" } });
  const ctx = defaultCtx({ fetchImpl: impl as never, env: { APP_TOKEN: "bearer-xyz" }, ownsHost: async () => true });
  const findings = await surfaceAssessor(asset, scopeWith({ allowValidation: true }), ctx);
  const mainCall = calls.find((c) => c.url.startsWith("https://"))!;
  assert.equal(mainCall.headers.Authorization, "bearer-xyz"); // credential sent to the owned host
  assert.ok(findings.some((f) => f.checkId === "web.auth.cacheable")); // authenticated-only finding fired
});

test("authenticated scan is refused (falls back to anonymous) when allowValidation is off", async () => {
  const { impl, calls } = recordingFetch({});
  const asset = hostAsset({ labOnly: true, auth: { header: "Authorization", valueEnv: "APP_TOKEN" } });
  const ctx = defaultCtx({ fetchImpl: impl as never, env: { APP_TOKEN: "bearer-xyz" }, ownsHost: async () => true });
  const findings = await surfaceAssessor(asset, scopeWith({ allowValidation: false }), ctx);
  assert.ok(calls.every((c) => !("Authorization" in c.headers))); // no credential sent without the gate
  assert.ok(!findings.some((f) => f.checkId === "web.auth.cacheable")); // auth-only check does not run anonymously
});

test("sameOriginLinks keeps same-origin http(s) links, drops external, anchors and logout", () => {
  const html = `<a href="/dashboard">d</a><a href="https://app.example.org/settings">s</a>
    <a href="https://evil.example.com/x">e</a><a href="/logout">out</a><a href="#top">t</a><a href="mailto:a@b.c">m</a>`;
  const links = sameOriginLinks("https://app.example.org/", html);
  assert.ok(links.includes("https://app.example.org/dashboard"));
  assert.ok(links.includes("https://app.example.org/settings"));
  assert.ok(!links.some((l) => l.includes("evil.example.com")));
  assert.ok(!links.some((l) => /logout/.test(l)));
});

test("access-control differential flags a page served identically with and without credentials", async () => {
  // Same big body for authed and anonymous → appears to enforce no auth.
  const bigBody = "x".repeat(2000);
  const impl = async (url: string, init?: RequestInit) => {
    const hdrs = (init?.headers ?? {}) as Record<string, string>;
    void hdrs; // served the same regardless of credentials
    const body = url.includes("/dashboard") || url === "https://app.example.org" || url.endsWith("app.example.org/") ? bigBody : "<a href=\"/dashboard\">d</a>" + bigBody;
    return new Response(body, { status: 200, headers: { "cache-control": "no-store" } });
  };
  const asset = hostAsset({ labOnly: true, auth: { header: "Authorization", valueEnv: "APP_TOKEN" } });
  const ctx = defaultCtx({ fetchImpl: impl as never, env: { APP_TOKEN: "t" }, ownsHost: async () => true });
  const findings = await surfaceAssessor(asset, scopeWith({ allowValidation: true }), ctx);
  assert.ok(findings.some((f) => f.checkId === "web.access_control.unauthenticated"));
});

test("access-control differential stays silent when the anonymous response differs (auth enforced)", async () => {
  const impl = async (url: string, init?: RequestInit) => {
    const authed = "Authorization" in ((init?.headers ?? {}) as Record<string, string>);
    const body = authed ? "x".repeat(2000) : "please log in"; // anonymous gets a small login page
    return new Response(body, { status: 200, headers: { "cache-control": "no-store" } });
  };
  const asset = hostAsset({ labOnly: true, auth: { header: "Authorization", valueEnv: "APP_TOKEN" } });
  const ctx = defaultCtx({ fetchImpl: impl as never, env: { APP_TOKEN: "t" }, ownsHost: async () => true });
  const findings = await surfaceAssessor(asset, scopeWith({ allowValidation: true }), ctx);
  assert.ok(!findings.some((f) => f.checkId === "web.access_control.unauthenticated"));
});
