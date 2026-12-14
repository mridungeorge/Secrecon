import { test } from "node:test";
import assert from "node:assert/strict";
import { parseScope, type LoadedScope } from "../authorization/loadScope";
import type { ScopeManifest } from "../authorization/scope.schema";
import type { AssessCtx } from "../assessors/context";
import { grantForScope } from "../active/gate";
import { EmergencyStop } from "../active/budget";
import type { ActiveRunContext } from "../active/types";
import {
  SHANNON_PROJECT_NOTE,
  assertShannonInvocationAllowed,
  loadShannonMockFindings,
  resolveMockFixture,
  shannonMockFindings,
} from "./shannon";

const FIXTURE = "targets/shannon-fixture/findings.json";

function makeScope(active: unknown, labOnly = true): LoadedScope {
  const manifest = {
    version: 1,
    scopeId: "shannon-test",
    attestation: {
      owner: "Test Lab",
      signatory: "Tester",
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
      approvers: ["Tester"],
      activeTesting: {
        enabled: true,
        authorization: {
          id: "auth-1",
          owner: "Test Lab",
          signatory: "Tester",
          statement: "I authorise bounded active testing against the loopback fixture.",
          approvedAt: "2026-01-01T00:00:00Z",
          expiresAt: "2027-01-01T00:00:00Z",
        },
        checks: ["integration.shannon.mock"],
        allowlist: [{ host: "localhost", paths: ["/"] }],
        allowCredentialAttempts: false,
        liveCredentialAttempts: false,
        allowStateChanging: false,
      },
    },
    assets: [{ kind: "surface", type: "host", value: "http://localhost:8098", labOnly, owned: true, active }],
  };
  return parseScope(manifest as unknown as ScopeManifest);
}

function makeRun(scope: LoadedScope): ActiveRunContext {
  const grant = grantForScope(scope.manifest, "Tester", "auth-1");
  assert.ok(grant);
  return {
    grant,
    runId: "run-shannon",
    stop: new EmergencyStop({ runId: "run-shannon", checkEnv: false, checkFile: false }),
    audit: () => {},
  };
}

function makeCtx(): AssessCtx {
  return {
    note: () => {},
    env: {},
    fetchImpl: async () => new Response(""),
    dns: { resolveTxt: async () => [], resolveMx: async () => [] },
    resolve: async () => ["127.0.0.1"],
    tcpProbe: async () => ({ open: false }),
    run: async () => null,
    tenantId: "test",
    ownsHost: async () => true,
  };
}

test("the mock adapter reads only a checked-in fixture and limits findings", () => {
  const findings = loadShannonMockFindings(FIXTURE, 5);
  assert.ok(findings.length >= 2);
  assert.equal(findings[0]!.id, "mock-001");
  assert.equal(loadShannonMockFindings(FIXTURE, 1).length, 1);
});

test("the mock adapter refuses a fixture path outside targets/", () => {
  assert.throws(() => resolveMockFixture("package.json"), /must live under targets/);
  assert.throws(() => resolveMockFixture("tsconfig.json"), /must live under targets/);
});

test("shannonMockFindings returns redacted mock findings without executing a binary", async () => {
  const scope = makeScope({ framework: { adapter: "shannon-mock", fixture: FIXTURE, maxFindings: 3 } });
  const findings = await shannonMockFindings(scope.manifest.assets[0]!, scope, makeCtx(), makeRun(scope));
  assert.equal(findings.length, 2);
  for (const f of findings) {
    assert.equal(f.checkId, "integration.shannon.mock");
    assert.equal(f.validation?.mode, "mock");
    assert.match(f.title, /^\[mock\]/);
    assert.ok(f.evidence.some((e) => e.includes(SHANNON_PROJECT_NOTE) || e.includes("no binary executed")));
  }
});

test("a real framework invocation is refused for a non-labOnly target", () => {
  const scope = makeScope({ framework: { adapter: "shannon-mock", fixture: FIXTURE } }, false);
  const invocation = {
    mode: "mock" as const,
    adapter: "shannon-mock" as const,
    version: "1.0.0",
    scopeId: "shannon-test",
    authorizationId: "auth-1",
    runId: "run-shannon",
    target: "http://localhost:8098",
  };
  assert.throws(() => assertShannonInvocationAllowed(invocation, scope), /not labOnly/);
});

test("a real framework invocation is refused when the authorisation does not match", () => {
  const scope = makeScope({ framework: { adapter: "shannon-mock", fixture: FIXTURE } });
  const invocation = {
    mode: "mock" as const,
    adapter: "shannon-mock" as const,
    version: "1.0.0",
    scopeId: "shannon-test",
    authorizationId: "someone-else",
    runId: "run-shannon",
    target: "http://localhost:8098",
  };
  assert.throws(() => assertShannonInvocationAllowed(invocation, scope), /authorisation id/);
});

test("the mock adapter refuses traversal and absolute paths that leave targets/", () => {
  assert.throws(() => resolveMockFixture("targets/../package.json"), /must live under targets/);
  assert.throws(() => resolveMockFixture("/etc/hostname"), /must live under targets/);
  assert.throws(() => resolveMockFixture("targets/no-such-file.json"), /not found/);
});
