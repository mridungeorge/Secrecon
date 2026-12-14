import { test } from "node:test";
import assert from "node:assert/strict";
import { parseScope, type LoadedScope } from "../authorization/loadScope";
import type { ScopeManifest } from "../authorization/scope.schema";
import type { AssessCtx } from "../assessors/context";
import {
  confirmationPhrase,
  evaluateActiveGate,
  grantForScope,
  grantFromPhrase,
} from "./gate";
import {
  ActiveStopError,
  BudgetExceededError,
  EmergencyStop,
  RedirectBlockedError,
  RunBudget,
  ScopeViolationError,
} from "./budget";
import { ScopedHttp, resolveLoopbackHost, readBoundedBody } from "./http";
import { maskIdentity, redact, redactDeep, redactUrl } from "./redact";
import { cveValidationFindings } from "./cve";
import { authzFindings } from "./authz";
import { webInjectionFindings } from "./webInjection";
import { credentialFindings } from "./credentials";
import { pocFindings } from "./poc";
import type { ActiveGrant, ActiveRunContext } from "./types";

const AUTH_ID = "auth-1";
const OPERATOR = "Tester";

interface MakeOpts {
  active?: unknown;
  activeTesting?: Record<string, unknown>;
  assetValue?: string;
  labOnly?: boolean;
}

function makeScope(opts: MakeOpts = {}): LoadedScope {
  const manifest = {
    version: 1,
    scopeId: "active-test",
    attestation: {
      owner: "Test Lab",
      signatory: OPERATOR,
      statement: "I own the local fixture and authorise bounded active testing against it only.",
      signedAt: "2026-01-01T00:00:00Z",
      expiresAt: "2027-01-01T00:00:00Z",
    },
    policy: {
      allowValidation: true,
      allowChangeProposals: true,
      inference: "none",
      allowPortScan: false,
      portScanExclude: [],
      cadence: "off",
      approvers: [OPERATOR],
      activeTesting: {
        enabled: true,
        authorization: {
          id: AUTH_ID,
          owner: "Test Lab",
          signatory: OPERATOR,
          statement: "I authorise bounded active testing against the loopback fixture.",
          approvedAt: "2026-01-01T00:00:00Z",
          expiresAt: "2027-01-01T00:00:00Z",
        },
        checks: ["*"],
        allowlist: [
          { host: "localhost", paths: ["/"] },
          { host: "127.0.0.1", paths: ["/"] },
        ],
        budget: {
          maxRequests: 50,
          maxAttempts: 20,
          requestsPerSecond: 20,
          timeoutMs: 2000,
          maxRedirects: 2,
          maxResponseBytes: 65536,
          maxDurationMs: 30_000,
        },
        allowCredentialAttempts: true,
        liveCredentialAttempts: false,
        allowStateChanging: true,
        ...opts.activeTesting,
      },
    },
    assets: [
      {
        kind: "surface",
        type: "host",
        value: opts.assetValue ?? "http://localhost:8098",
        labOnly: opts.labOnly ?? true,
        owned: true,
        ...(opts.active !== undefined ? { active: opts.active } : {}),
      },
    ],
  };
  return parseScope(manifest as unknown as ScopeManifest);
}

function makeGrant(scope: LoadedScope, operator = OPERATOR): ActiveGrant {
  const grant = grantForScope(scope.manifest, operator, AUTH_ID);
  assert.ok(grant, "expected a grant");
  return grant;
}

function makeRun(grant: ActiveGrant): { run: ActiveRunContext; events: { event: string; data: unknown }[] } {
  const events: { event: string; data: unknown }[] = [];
  const run: ActiveRunContext = {
    grant,
    runId: "run-1234",
    stop: new EmergencyStop({ runId: "run-1234", checkEnv: false, checkFile: false }),
    audit: (event, data) => events.push({ event, data }),
  };
  return { run, events };
}

function makeCtx(fetchImpl: AssessCtx["fetchImpl"], env: Record<string, string> = {}): AssessCtx {
  return {
    note: () => {},
    env,
    fetchImpl,
    dns: { resolveTxt: async () => [], resolveMx: async () => [] },
    resolve: async () => ["127.0.0.1"],
    tcpProbe: async () => ({ open: false }),
    run: async () => null,
    tenantId: "test",
    ownsHost: async () => true,
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
}

// ---------------------------------------------------------------------------
// Authorization gate
// ---------------------------------------------------------------------------

test("gate allows a labOnly loopback asset with a matching per-run grant", () => {
  const scope = makeScope();
  const asset = scope.manifest.assets[0]!;
  const result = evaluateActiveGate(asset, scope, "web.sqli.canary", makeGrant(scope));
  assert.equal(result.allowed, true);
});

test("gate is inert without a per-run confirmation", () => {
  const scope = makeScope();
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", undefined);
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /no per-run/i);
});

test("gate refuses a non-labOnly asset", () => {
  const scope = makeScope({ labOnly: false });
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", makeGrant(scope));
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /non-labOnly/i);
});

test("gate refuses a non-loopback host", () => {
  const scope = makeScope({ assetValue: "http://example.com:8098" });
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", makeGrant(scope));
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /not loopback/i);
});

test("gate refuses an expired authorisation", () => {
  const scope = makeScope();
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", makeGrant(scope), {
    now: new Date("2028-01-01T00:00:00Z"),
  });
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /expired/i);
});

test("gate refuses a confirming operator who is not a scope approver", () => {
  const scope = makeScope();
  const grant = makeGrant(scope);
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", { ...grant, operator: "Mallory" });
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /not an approver/i);
});

test("gate refuses a check that is not on the active-check allowlist", () => {
  const scope = makeScope({ activeTesting: { checks: ["web.sqli.canary"] } });
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.xss.reflection", makeGrant(scope));
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /allowlist/i);
});

test("gate refuses credential checks unless they are explicitly enabled and never live", () => {
  const disabled = makeScope({ activeTesting: { allowCredentialAttempts: false } });
  const denied = evaluateActiveGate(disabled.manifest.assets[0]!, disabled, "cred.brute_force", makeGrant(disabled));
  assert.equal(denied.allowed, false);

  const live = makeScope({ activeTesting: { liveCredentialAttempts: true } });
  const liveDenied = evaluateActiveGate(live.manifest.assets[0]!, live, "cred.brute_force", makeGrant(live));
  assert.equal(liveDenied.allowed, false);
  if (!liveDenied.allowed) assert.match(liveDenied.reason, /live credential/i);
});

test("gate refuses state-changing PoCs unless explicitly enabled", () => {
  const scope = makeScope({ activeTesting: { allowStateChanging: false } });
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "poc.state_change.validated", makeGrant(scope));
  assert.equal(result.allowed, false);
  if (!result.allowed) assert.match(result.reason, /state-changing/i);
});

test("a phrase-built grant must match exactly and names the right scope/authorisation", () => {
  const scope = makeScope();
  const phrase = confirmationPhrase(scope.manifest.scopeId, AUTH_ID);
  assert.ok(grantFromPhrase(scope.manifest, OPERATOR, phrase));
  assert.equal(grantFromPhrase(scope.manifest, OPERATOR, `${phrase} please`), null);
  assert.equal(grantForScope(scope.manifest, OPERATOR, "other-auth"), null);

  const grant = makeGrant(scope);
  const crossScope = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", { ...grant, scopeId: "other" });
  assert.equal(crossScope.allowed, false);
});

// ---------------------------------------------------------------------------
// Budget, stop and caps
// ---------------------------------------------------------------------------

function budgetFor(maxRequests: number, maxAttempts: number, requestsPerSecond = 1000): { budget: RunBudget; stop: EmergencyStop } {
  const stop = new EmergencyStop({ runId: "b", checkEnv: false, checkFile: false });
  const budget = new RunBudget(
    { maxRequests, maxAttempts, requestsPerSecond, timeoutMs: 1000, maxRedirects: 2, maxResponseBytes: 1024, maxDurationMs: 10_000 },
    stop,
    "b",
  );
  return { budget, stop };
}

test("request and attempt caps are hard limits", async () => {
  const { budget } = budgetFor(2, 2);
  await budget.beforeRequest();
  await budget.beforeRequest();
  await assert.rejects(() => budget.beforeRequest(), BudgetExceededError);

  budget.beforeAttempt();
  budget.beforeAttempt();
  assert.throws(() => budget.beforeAttempt(), BudgetExceededError);
});

test("emergency stop blocks further traffic immediately", async () => {
  const { budget, stop } = budgetFor(10, 10);
  stop.stop("operator pressed stop");
  await assert.rejects(() => budget.beforeRequest(), ActiveStopError);
});

test("the SECRECON_EMERGENCY_STOP env var stops a run out of band", () => {
  const previous = process.env.SECRECON_EMERGENCY_STOP;
  process.env.SECRECON_EMERGENCY_STOP = "1";
  try {
    const stop = new EmergencyStop({ runId: "env", checkFile: false });
    assert.throws(() => stop.assertRunning(), ActiveStopError);
  } finally {
    if (previous === undefined) delete process.env.SECRECON_EMERGENCY_STOP;
    else process.env.SECRECON_EMERGENCY_STOP = previous;
  }
});

// ---------------------------------------------------------------------------
// Scoped HTTP: redirects, allowlist, DNS and scope enforcement
// ---------------------------------------------------------------------------

function gateAndScope(activeTesting?: Record<string, unknown>): { scope: LoadedScope; gate: Extract<ReturnType<typeof evaluateActiveGate>, { allowed: true }> } {
  const scope = makeScope({ activeTesting });
  const result = evaluateActiveGate(scope.manifest.assets[0]!, scope, "web.sqli.canary", makeGrant(scope));
  assert.ok(result.allowed, "gate should allow the test request");
  return { scope, gate: result };
}

test("a redirect outside the allowlist is blocked and never requested", async () => {
  const { scope, gate } = gateAndScope();
  const { run } = makeRun(makeGrant(scope));
  const { budget } = budgetFor(10, 10);
  const calls: string[] = [];
  const ctx = makeCtx(async (url) => {
    calls.push(String(url));
    return new Response("", { status: 302, headers: { location: "http://example.com/evil" } });
  });
  const client = new ScopedHttp({ asset: scope.manifest.assets[0]!, scope, ctx, gate: gate.gate, budget, run });
  await assert.rejects(() => client.request("/search?q=x"), RedirectBlockedError);
  assert.equal(calls.length, 1, "the external redirect target must never be fetched");
});

test("a request outside the allowlisted path prefixes is refused before any fetch", async () => {
  const { scope, gate } = gateAndScope({ allowlist: [{ host: "localhost", paths: ["/search"] }] });
  const { run } = makeRun(makeGrant(scope));
  const { budget } = budgetFor(10, 10);
  let called = 0;
  const ctx = makeCtx(async () => {
    called++;
    return new Response("ok");
  });
  const client = new ScopedHttp({ asset: scope.manifest.assets[0]!, scope, ctx, gate: gate.gate, budget, run });
  await assert.rejects(() => client.request("/admin"), ScopeViolationError);
  assert.equal(called, 0);
});

test("DNS answers outside loopback are rejected; localhost is pinned", async () => {
  await assert.rejects(() => resolveLoopbackHost("fixture.example", async () => ["93.184.216.34"]), ScopeViolationError);
  assert.equal(await resolveLoopbackHost("localhost", async () => []), "127.0.0.1");
});

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

test("redaction removes credentials, cookies, tokens and URL query strings", () => {
  const authHeader = redact("Authorization: Bearer abc.def.ghi");
  assert.match(authHeader, /\*\*\*/);
  assert.ok(!authHeader.includes("abc.def.ghi"));
  assert.ok(!redact("Cookie: session=supersecret").includes("supersecret"));
  assert.ok(!redact('password="hunter2"').includes("hunter2"));
  assert.ok(!redact("token=abcdef123456").includes("abcdef123456"));

  const url = redactUrl("http://user:pass@localhost:8098/a?token=secret#frag");
  assert.equal(url, "http://localhost:8098/a?…");
  assert.ok(!url.includes("secret"));
});

test("identities are masked and deep redaction masks secret-shaped keys", () => {
  assert.equal(maskIdentity("alice@example.com"), "a***@example.com");
  assert.equal(maskIdentity("alice"), "a***");
  const out = redactDeep({ password: "x", nested: { apiKey: "y", ok: "z" } }) as Record<string, unknown>;
  assert.equal(out.password, "***");
  const nested = out.nested as Record<string, unknown>;
  assert.equal(nested.apiKey, "***");
  assert.equal(nested.ok, "z");
});

// ---------------------------------------------------------------------------
// Credential assessment: synthetic accounts, caps and lockout-aware stopping
// ---------------------------------------------------------------------------

function credentialScope(overrides: Record<string, unknown> = {}): LoadedScope {
  const active = {
    credentials: {
      path: "/login",
      accounts: [
        { id: "alice", usernameEnv: "U_ALICE" },
        { id: "admin", usernameEnv: "U_ADMIN" },
      ],
      passwordListEnv: "PASSWORDS",
      defaultPairsEnv: "DEFAULTS",
      maxAttempts: 6,
      maxAttemptsPerAccount: 2,
      delayMs: 0,
      ...overrides,
    },
  };
  return makeScope({ active });
}

function loginFixture(accounts: Record<string, string>, lockAfter = 3): AssessCtx["fetchImpl"] {
  const failures = new Map<string, number>();
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { username?: string; password?: string };
    const username = body.username ?? "";
    const count = failures.get(username) ?? 0;
    if (count >= lockAfter) return new Response("SECRECON-LOCKED", { status: 423 });
    if (accounts[username] === body.password) return new Response("SECRECON-LOGIN-OK", { status: 200 });
    const next = count + 1;
    failures.set(username, next);
    if (next >= lockAfter) return new Response("SECRECON-LOCKED", { status: 423 });
    return new Response("SECRECON-LOGIN-FAIL", { status: 401 });
  };
}

test("default credentials are detected against a synthetic account", async () => {
  const scope = credentialScope();
  const { run } = makeRun(makeGrant(scope));
  const ctx = makeCtx(loginFixture({ admin: "admin123", alice: "password1" }), {
    U_ALICE: "alice",
    U_ADMIN: "admin",
    PASSWORDS: JSON.stringify(["wrong1", "wrong2"]),
    DEFAULTS: JSON.stringify([{ username: "admin", password: "admin123" }]),
  });
  const findings = await credentialFindings(scope.manifest.assets[0]!, scope, ctx, run);
  const finding = findings.find((f) => f.checkId === "cred.default_credentials");
  assert.ok(finding, "expected a default-credentials finding");
  assert.ok(finding!.evidence.every((e) => !e.includes("admin123")), "the password must never appear in evidence");
});

test("lockout stops further attempts for an account and is reported as a positive control", async () => {
  const scope = credentialScope({ accounts: [{ id: "alice", usernameEnv: "U_ALICE" }], maxAttempts: 10, maxAttemptsPerAccount: 5 });
  const { run, events } = makeRun(makeGrant(scope));
  const ctx = makeCtx(loginFixture({ alice: "password1" }, 3), {
    U_ALICE: "alice",
    PASSWORDS: JSON.stringify(["bad1", "bad2", "bad3", "bad4", "bad5"]),
    DEFAULTS: JSON.stringify([]),
  });
  const findings = await credentialFindings(scope.manifest.assets[0]!, scope, ctx, run);
  const attempts = events.filter((e) => e.event === "active_attempt").length;
  assert.ok(attempts <= 3, `expected at most 3 attempts before lockout, got ${attempts}`);
  assert.ok(findings.some((f) => f.checkId === "cred.lockout_observed"));
  assert.ok(!findings.some((f) => f.checkId === "cred.brute_force"));
});

test("the configured attempt cap bounds total credential requests", async () => {
  const scope = credentialScope({ accounts: [{ id: "alice", usernameEnv: "U_ALICE" }], maxAttempts: 2, maxAttemptsPerAccount: 5 });
  const { run, events } = makeRun(makeGrant(scope));
  const ctx = makeCtx(loginFixture({ alice: "correct" }, 99), {
    U_ALICE: "alice",
    PASSWORDS: JSON.stringify(["a", "b", "c", "d", "e"]),
    DEFAULTS: JSON.stringify([]),
  });
  await credentialFindings(scope.manifest.assets[0]!, scope, ctx, run);
  const attempts = events.filter((e) => e.event === "active_attempt").length;
  assert.equal(attempts, 2);
});

// ---------------------------------------------------------------------------
// State-changing PoC: preview, apply, verify, cleanup/rollback
// ---------------------------------------------------------------------------

function pocScope(): LoadedScope {
  const active = {
    pocs: [
      {
        id: "profile-note",
        title: "Set a profile note on a disposable lab resource",
        previewPath: "/__fixture/poc/preview",
        applyPath: "/__fixture/poc/apply",
        statePath: "/__fixture/poc/state",
        cleanupPath: "/__fixture/poc/cleanup",
        rollbackPath: "/__fixture/poc/rollback",
        resourcePrefix: "sec-recon-lab-",
        expectedMarker: "SECRECON-POC-APPLIED",
      },
    ],
  };
  return makeScope({ active });
}

function pocFixture(mode: "ok" | "rollback" | "cleanup-fails"): { fetchImpl: AssessCtx["fetchImpl"]; state: Map<string, string> } {
  const state = new Map<string, string>();
  const fetchImpl: AssessCtx["fetchImpl"] = async (input, init) => {
    const url = new URL(String(input));
    const body = init?.body ? (JSON.parse(String(init.body)) as { resource?: string; value?: string }) : {};
    const resource = body.resource ?? url.searchParams.get("resource") ?? "";
    switch (url.pathname) {
      case "/__fixture/poc/preview":
        return jsonResponse({ preview: `set ${resource} = ${url.searchParams.get("value") ?? ""}` });
      case "/__fixture/poc/apply":
        state.set(resource, body.value ?? "");
        return jsonResponse({ applied: true, marker: "SECRECON-POC-APPLIED" });
      case "/__fixture/poc/state":
        return jsonResponse({ value: state.get(resource) ?? null });
      case "/__fixture/poc/cleanup":
        if (mode !== "cleanup-fails" && mode !== "rollback") state.delete(resource);
        return jsonResponse({ cleaned: true });
      case "/__fixture/poc/rollback":
        if (mode !== "cleanup-fails") state.delete(resource);
        return jsonResponse({ rolledBack: true });
      default:
        return new Response("not found", { status: 404 });
    }
  };
  return { fetchImpl, state };
}

test("a PoC applies to a disposable resource, verifies, and cleans up", async () => {
  const scope = pocScope();
  const { run } = makeRun(makeGrant(scope));
  const fixture = pocFixture("ok");
  const findings = await pocFindings(scope.manifest.assets[0]!, scope, makeCtx(fixture.fetchImpl), run);
  assert.ok(findings.some((f) => f.checkId === "poc.state_change.validated"));
  assert.ok(!findings.some((f) => f.checkId === "poc.cleanup.failed"));
  assert.equal([...fixture.state.keys()].filter((k) => k.startsWith("sec-recon-lab-")).length, 0);
});

test("a rollback removes the disposable resource when cleanup alone does not", async () => {
  const scope = pocScope();
  const { run, events } = makeRun(makeGrant(scope));
  const fixture = pocFixture("rollback");
  const findings = await pocFindings(scope.manifest.assets[0]!, scope, makeCtx(fixture.fetchImpl), run);
  assert.ok(events.some((e) => e.event === "active_poc" && (e.data as { step?: string }).step === "rollback"));
  assert.ok(findings.some((f) => f.checkId === "poc.state_change.validated"));
  assert.ok(!findings.some((f) => f.checkId === "poc.cleanup.failed"));
});

test("unverified cleanup is reported as a high-severity finding", async () => {
  const scope = pocScope();
  const { run } = makeRun(makeGrant(scope));
  const fixture = pocFixture("cleanup-fails");
  const findings = await pocFindings(scope.manifest.assets[0]!, scope, makeCtx(fixture.fetchImpl), run);
  const failed = findings.find((f) => f.checkId === "poc.cleanup.failed");
  assert.ok(failed, "expected a cleanup-failure finding");
  assert.equal(failed!.severity, "high");
});

test("a PoC refuses a resource prefix that is not a disposable SecRecon lab prefix", async () => {
  // The schema itself rejects a bad prefix; assert that explicitly.
  assert.throws(() =>
    makeScope({
      active: {
        pocs: [
          {
            id: "bad",
            title: "bad",
            previewPath: "/a",
            applyPath: "/b",
            statePath: "/c",
            cleanupPath: "/d",
            resourcePrefix: "prod-",
            expectedMarker: "x",
          },
        ],
      },
    }),
  );
});

function authzScope(checks = ["authz.*"]): LoadedScope {
  return makeScope({
    activeTesting: { checks },
    active: {
      identities: [
        { id: "alice", role: "user", credentialEnv: "TOKEN_A", header: "Authorization" },
        { id: "bob", role: "user", credentialEnv: "TOKEN_B", header: "Authorization" },
      ],
      resources: [
        { id: "object-a", path: "/objects/a", kind: "object", owner: "alice", seedMarker: "SEED-A", expected: { alice: "allow", bob: "deny" } },
        { id: "admin-a", path: "/admin/a", kind: "admin", owner: "admin", seedMarker: "SEED-ADMIN", expected: { anonymous: "deny" } },
      ],
    },
  });
}

test("IDOR-only authorization never requests admin bypass resources", async () => {
  const scope = authzScope(["authz.idor.cross_identity"]);
  const { run } = makeRun(makeGrant(scope));
  const calls: string[] = [];
  const ctx = makeCtx(async (url) => {
    calls.push(new URL(url).pathname);
    return new Response("SEED-A");
  }, { TOKEN_A: "alice", TOKEN_B: "bob" });
  const findings = await authzFindings(scope.manifest.assets[0]!, scope, ctx, run);
  assert.deepEqual(calls, ["/objects/a", "/objects/a"]);
  assert.deepEqual(findings.map((f) => f.checkId), ["authz.idor.cross_identity"]);
});

test("bypass-only authorization never requests IDOR resources", async () => {
  const scope = authzScope(["authz.auth_bypass.identity"]);
  const { run } = makeRun(makeGrant(scope));
  const calls: string[] = [];
  const ctx = makeCtx(async (url) => {
    calls.push(new URL(url).pathname);
    return new Response("SEED-ADMIN");
  }, { TOKEN_A: "alice", TOKEN_B: "bob" });
  await authzFindings(scope.manifest.assets[0]!, scope, ctx, run);
  assert.deepEqual(calls, ["/admin/a"]);
});

test("a failed authorized-user positive control is inconclusive, never a bypass finding", async () => {
  const scope = authzScope();
  const { run, events } = makeRun(makeGrant(scope));
  const ctx = makeCtx(async () => new Response("forbidden", { status: 403 }), { TOKEN_A: "alice", TOKEN_B: "bob" });
  const findings = await authzFindings(scope.manifest.assets[0]!, scope, ctx, run);
  assert.equal(findings.length, 0);
  assert.ok(events.some((e) => e.event === "active_authz_inconclusive"));
});

for (const contentType of ["text/plain", "application/json"]) {
  test(`XSS reflection in ${contentType} is not reported as executable HTML`, async () => {
    const scope = makeScope({ active: { endpoints: [
      { id: "xss", path: "/profile", method: "GET", param: "name", location: "query", checks: ["xss"], safeValue: "baseline" },
    ] } });
    const { run } = makeRun(makeGrant(scope));
    const ctx = makeCtx(async (url) => new Response(new URL(url).searchParams.get("name"), { headers: { "content-type": contentType } }));
    assert.equal((await webInjectionFindings(scope.manifest.assets[0]!, scope, ctx, run)).length, 0);
  });
}

test("response cap cancels the stream before buffering the remaining body", async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("a".repeat(1500)));
    },
    cancel() { cancelled = true; },
  }));
  const result = await readBoundedBody(response, 1024);
  assert.equal(Buffer.byteLength(result.body), 1024);
  assert.equal(result.truncated, true);
  assert.equal(cancelled, true);
});

test("response byte cap preserves UTF-8 boundaries and distinguishes exact-size responses", async () => {
  const split = await readBoundedBody(new Response("😀😀"), 5);
  assert.equal(split.body, "😀");
  assert.equal(split.truncated, true);
  const exact = await readBoundedBody(new Response("abcd"), 4);
  assert.deepEqual(exact, { body: "abcd", truncated: false });
});

for (const [status, advisory, expected] of [[200, "CVE-2021-41773", true], [500, "CVE-2021-41773", false], [200, "CVE-2099-99999", false]] as const) {
  test(`CVE fixture confirmation validates HTTP status and declared advisory: ${status}/${advisory}`, async () => {
    const scope = makeScope({ active: { cve: {} } });
    const { run } = makeRun(makeGrant(scope));
    const ctx = makeCtx(async (url, init) => {
      if (new URL(url).pathname === "/__fixture/cve") {
        return jsonResponse({ product: "Synthetic fixture", version: "1.0", cves: ["CVE-2021-41773"] });
      }
      const body = JSON.parse(String(init?.body));
      return jsonResponse({ validated: true, marker: `SECRECON-CVE-VALIDATED:${body.canary}`, advisory }, status);
    });
    const findings = await cveValidationFindings(scope.manifest.assets[0]!, scope, ctx, run);
    const confirmation = findings.find((f) => f.checkId === "network.cve.active_validation");
    assert.equal(Boolean(confirmation), expected);
    if (confirmation) {
      assert.equal(confirmation.severity, "info");
      assert.equal(confirmation.confidence, "low");
      assert.match(confirmation.title, /exploitability not tested/);
    }
  });
}

test("the request budget is shared across web and authorization modules", async () => {
  const scope = authzScope();
  scope.manifest.policy.activeTesting!.checks = ["web.*", "authz.*"];
  scope.manifest.policy.activeTesting!.budget.maxRequests = 2;
  const asset = scope.manifest.assets[0]!;
  assert.equal(asset.kind, "surface");
  if (asset.kind !== "surface" || !asset.active) throw new Error("missing lab asset");
  asset.active.endpoints.push({ id: "profile", path: "/profile", method: "GET", param: "name", location: "query", checks: ["xss"], safeValue: "baseline" });
  const { run } = makeRun(makeGrant(scope));
  const calls: string[] = [];
  const ctx = makeCtx(async (url) => {
    const parsed = new URL(url);
    calls.push(parsed.pathname);
    return new Response(parsed.searchParams.get("name"), { headers: { "content-type": "text/html" } });
  }, { TOKEN_A: "alice", TOKEN_B: "bob" });
  await webInjectionFindings(asset, scope, ctx, run);
  await authzFindings(asset, scope, ctx, run);
  assert.deepEqual(calls, ["/profile", "/profile"]);
});

test("concurrent callers cannot exceed a shared request cap", async () => {
  const { budget } = budgetFor(1, 1);
  const results = await Promise.allSettled([budget.beforeRequest(), budget.beforeRequest(), budget.beforeRequest()]);
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  assert.equal(budget.requestCount, 1);
});
