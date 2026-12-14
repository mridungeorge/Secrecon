# Active testing (opt-in, lab-only)

SecRecon's active-testing layer is a **bounded validation capability**, not an
exploit tool. It exists so detection content can be proven against a fixture
whose "success" is only ever a SecRecon-owned marker. It never extracts data,
runs a shell, persists an implant, changes a real service, or touches a target
that is not a loopback lab fixture.

Everything below is off by default.

## Safety model

A single active request is sent only when **all** of these hold:

1. `policy.activeTesting.enabled` is `true`.
2. The scope records an unexpired `policy.activeTesting.authorization`
   (id, signatory, approval/expiry timestamps).
3. The current run supplies a **matching per-run grant**: the exact phrase
   `AUTHORIZE ACTIVE TESTING <scopeId> <authorizationId>`, a confirming
   operator who is in `policy.approvers`, and a confirmation time less than
   15 minutes old.
4. The asset is `kind: surface`, `labOnly: true`, and resolves to **loopback
   only** (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`).
5. The host is on `policy.activeTesting.allowlist`, the path is within the
   allowlisted prefixes, and the check id matches `policy.activeTesting.checks`.
6. Credential checks additionally require `allowCredentialAttempts: true` and
   `liveCredentialAttempts: false` (the latter must stay false; this build never
   makes live/real credential attempts).
7. State-changing checks additionally require `allowStateChanging: true`.
8. A `RunBudget` clamps every request/attempt to hard ceilings, applies a rate
   limit, a per-request timeout and a total duration, and honours an emergency
   stop.

On **every redirect hop** the client repeats the scope, allowlist, loopback and
DNS checks. A redirect outside the allowlist is blocked and never requested.
DNS answers outside loopback are refused before connecting.

Traffic is transparently labelled (`X-SecRecon-Validation: <runId>`,
`X-SecRecon-Authorization: <authId>`, `User-Agent: SecRecon-ActiveValidation`).
There is no stealth, evasion or persistence.

## What each check does (and does not do)

| checkId | mode | what "success" means | what it never does |
| --- | --- | --- | --- |
| `web.sqli.canary` | active | a seeded fixture row marker is returned for a tautology canary | extracts or changes data |
| `web.xss.reflection` | active | a markup canary is reflected verbatim while the baseline is not | executes script |
| `web.ssti.canary` | active | the constant `{{7*7}}` evaluates to `49` | accesses objects or commands |
| `web.cmdi.canary` | active | the fixture simulates an echo of a synthetic marker | spawns a process |
| `web.path_traversal.canary` | active | a fixture-owned marker file is read | reads any real file |
| `authz.idor.cross_identity` | active | a second declared identity reads another identity's seeded resource | enumerates or reads unrelated data |
| `authz.auth_bypass.identity` | active | a declared identity/anonymous caller reaches a seeded admin resource | fuzzes routes |
| `network.cve.passive` | passive | fixture version metadata matches published CVEs | sends exploit traffic |
| `network.cve.active_validation` | active | a benign fixture token confirms the component | executes an exploit |
| `cred.default_credentials` | active | a synthetic default pair is accepted | ends after the attempt |
| `cred.password_spray` | active | one synthetic password works for a synthetic account | exceeds caps |
| `cred.brute_force` | active | a short, capped synthetic list works | continues after lockout |
| `cred.lockout_observed` | active | lockout was observed and respected (positive control) | keeps trying |
| `poc.state_change.validated` | active | a previewed change was applied to a disposable `sec-recon-lab-*` resource, verified and cleaned up | touches a real service |
| `poc.cleanup.failed` | active | cleanup could not be verified (reported loudly) | hides leftover state |
| `integration.shannon.mock` | mock | checked-in mock findings, gated like any other check | installs or runs a real framework |

Findings carry `target`, `checkId`, `evidence`, `confidence`, `impact`,
`remediation`, `checkVersion`, `validation` provenance, `authorizationId` and
`runId`. Evidence is redacted before it is stored: no credential, cookie,
token or raw response body is retained.

## Run the demo

The demo starts the bundled loopback web fixture, supplies a matching per-run
grant, and prints the structured findings. It does not leave the machine.

```bash
npm run demo:active
```

This uses `authorization/scope.active-lab.yaml` and synthetic env values set by
the demo itself. The target is `http://localhost:8098` only.

## CLI

Supply the per-run confirmation as either the authorisation id or the exact
phrase, and name the confirming operator (must be a scope approver):

```bash
SECRECON_ACTIVE_OPERATOR="Lab Operator" \
  npm run cli -- authorization/scope.active-lab.yaml --confirm-active lab-auth-2026-12
```

Without `--confirm-active` the active layer is silently skipped, even when the
scope enables it.

## API

The server must opt in with `SECRECON_ACTIVE_TESTING=1`. The caller must send
the confirmation header and the operator must be a scope approver. Select the
active-lab scope through the normal `?scope=` mechanism (for example, point the
self-test slot at it with `SECRECON_SELFTEST_SCOPE=authorization/scope.active-lab.yaml`
and request `?scope=selftest`):

```bash
SECRECON_ACTIVE_TESTING=1 \
SECRECON_ACTIVE_OPERATOR="Lab Operator" \
SECRECON_SELFTEST_SCOPE=authorization/scope.active-lab.yaml \
  npm run dev
# then, against the SSE engagement route:
#   X-SecRecon-Confirm-Active: lab-auth-2026-12
# or the exact phrase
```

An unattended/scheduled run never carries a grant and always skips active
testing.

## Scope reference

See `authorization/scope.active-lab.yaml` for a complete example. The relevant
manifest blocks are:

```yaml
policy:
  activeTesting:
    enabled: true
    authorization:
      id: lab-auth-2026-12
      owner: "…"
      signatory: "…"
      statement: "…"
      approvedAt: "2026-12-01T00:00:00Z"
      expiresAt: "2027-06-01T00:00:00Z"
    checks: ["web.*", "authz.*", "cred.*", "network.cve.*", "poc.*"]
    allowlist:
      - { host: "localhost", paths: ["/"] }
    budget: { maxRequests: 160, maxAttempts: 30, requestsPerSecond: 5, timeoutMs: 4000, maxRedirects: 3, maxResponseBytes: 262144, maxDurationMs: 120000 }
    allowCredentialAttempts: true
    liveCredentialAttempts: false
    allowStateChanging: true

assets:
  - kind: surface
    type: host
    value: "http://localhost:8098"
    labOnly: true
    owned: true
    active:
      endpoints: [...]        # injectable fixture endpoints + canary checks
      identities: [...]       # synthetic identities; credentials from env vars
      resources: [...]        # seeded resources + expected allow/deny
      credentials: {...}      # synthetic accounts; password lists from env
      pocs: [...]             # disposable state-changing PoCs
      cve: {...}              # fixture metadata identification
      framework: {...}        # shannon-mock only
```

Secrets are never stored in the manifest: identities and accounts name
environment variables, and password/default lists are read from env. The
demo sets synthetic values such as `SECRECON_LAB_TOKEN_ALICE=lab-token-alice`.

## Emergency stop and budgets

- In-process: `EmergencyStop.stop(reason)` aborts every pending request.
- Out of band: set `SECRECON_EMERGENCY_STOP` or create
  `SECRECON_EMERGENCY_STOP_FILE` (default `/tmp/secrecon-emergency-stop`).
- The manifest budget is clamped to hard ceilings (`src/active/types.ts →
  ACTIVE_HARD_LIMITS`); a scope cannot raise them.
- Request and attempt counters are one-way: exceeding one ends the run, it does
  not silently continue.

## The Shannon integration\n\nThe user identified [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon).\nThe active `shannon-mock` adapter remains a local fixture. Real upstream SARIF\nreports can now be imported offline using `npm run import:shannon`; see\n[Shannon integration](shannon-integration.md). Report import does not launch\nthe framework, authorize active tests or verify exploitability. Automatic\nframework execution remains unimplemented.\n\n## Deliberately not built

- Real exploit-framework execution (including a real Shannon integration).
- ZAP active scan, weaponised network exploitation, or arbitrary SQLi/XSS/RCE
  payloads beyond fixture-owned markers.
- Real credential attacks: `liveCredentialAttempts` is refused outright.
- Per-person OSINT.
- Anything against a non-loopback or non-`labOnly` target.

## Tests

`src/active/active.test.ts` and `src/integrations/shannon.test.ts` cover the
gate, scope/DNS/allowlist enforcement, redirect blocking, request/attempt caps,
emergency stop, redaction, credential lockout, PoC cleanup/rollback and the
Shannon mock. Run the full suite with `npm test`.

## Expanded lab validation (2026-12-14)

Run `npm run benchmark:active` for an integration benchmark over actual HTTP
on ephemeral loopback ports. It runs all five web canaries plus seeded
IDOR/auth-bypass checks against both vulnerable and hardened fixture instances,
for query, form and JSON input. The 42 result rows compare exact expected and
observed finding counts; a missing detection, unexpected finding or negative
control failure exits nonzero. This is fixture coverage, not a real-target
accuracy measurement. It neither runs an external framework nor includes mock
framework findings in its score.

The fixture accepts `buildServer({ hardened: true })`. Hardened mode escapes
HTML, treats template input as data, suppresses the simulated SQL/command
canaries, denies marker-file traversal, and enforces seeded object ownership
and admin roles. The existing local `/__fixture/config` switch controls this
mode as well as the header-hardening rehearsal.

Additional correctness guarantees:
- IDOR and auth-bypass permissions are independent; one check grant cannot
  authorize the other.
- A failed expected-allow control produces an inconclusive audit event, not a
  vulnerability finding.
- XSS reflection requires successful HTML/XHTML, is medium confidence, and
  does not claim browser script execution. Error/truncated responses cannot
  establish a web-canary finding.
- The HTTP client reads only up to the response byte cap and cancels the
  remaining stream. Split UTF-8 sequences are not retained.
- Request/attempt budgets are shared across modules and assets within one
  run; concurrent request reservations cannot exceed the request cap.
- CVE fixture metadata is unverified. Its confirmation endpoint only proves
  the fixture protocol works; it does not prove CVE applicability or
  exploitability. Confirmations are informational, low confidence, require a
  successful complete response, and must name an advisory in the fixture metadata.

Still absent: real network exploit execution, real Shannon execution,
destructive actions, detection evasion and per-person OSINT. Credential
scenarios remain synthetic; state-changing PoCs remain disposable lab changes
with cleanup. The new benchmark does not expand these capabilities.
