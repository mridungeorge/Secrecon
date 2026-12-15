<p align="center">
  <img src="docs/assets/banner.svg" alt="SecRecon: defence-only security assessment for assets you own" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-c9a54f?style=flat-square&labelColor=0e192b"></a>
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-9ba7b8?style=flat-square&labelColor=0e192b&logo=typescript&logoColor=efe9da">
  <img alt="Next.js 16" src="https://img.shields.io/badge/Next.js-16-9ba7b8?style=flat-square&labelColor=0e192b&logo=nextdotjs&logoColor=efe9da">
  <img alt="Node 20.9 or later" src="https://img.shields.io/badge/node-%E2%89%A520.9-9ba7b8?style=flat-square&labelColor=0e192b&logo=nodedotjs&logoColor=efe9da">
  <img alt="Defence only" src="https://img.shields.io/badge/scope-defence%20only-6fd6a2?style=flat-square&labelColor=0e192b">
</p>

# SecRecon

A defence-only security platform for assets you own. It assesses them read-only,
maps what it finds to MITRE ATT&CK v20.1, MITRE ATLAS v2026.11 and the OWASP LLM
Top 10 (2025), and proposes MITRE D3FEND hardening that a named person approves.
It never attacks a third party and never produces a weaponised exploit.

It is one TypeScript core with two faces: a web console (Next.js) and a CLI.

**Try it:** [secrecon.georgemridun.dev](https://secrecon.georgemridun.dev), the public demo. No account; it runs the bundled lab self-test, or a domain you prove you own.

<p align="center">
  <img src="docs/demo/tour.gif" alt="A tour of the console: the dashboard counts up a recorded self-test run, then the analyst brief, findings, approvals and the Essential Eight view" width="100%">
</p>

The tour and screenshots show a real recorded run against the bundled lab target,
not a real estate. The full 47-second walkthrough is in `docs/demo/walkthrough.mp4`.

| | |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Attack chains](docs/screenshots/attack-chains.png) |
| **Dashboard**: posture, exposure by surface, what needs your decision | **Attack chains**: how findings could combine, each step linked to its evidence |
| ![Findings](docs/screenshots/findings.png) | ![Approvals](docs/screenshots/approvals.png) |
| **Findings**: evidence, framework mappings and a proposed fix | **Approvals**: nothing changes until a named person approves |

More: [Essential Eight compliance view](docs/screenshots/compliance.png).

## How it works

```mermaid
flowchart TB
  A["Scope manifest<br/>owner attestation + expiry"] --> B{"DNS ownership<br/>check"}
  B -- "not verified" --> X["Refused"]
  B -- "verified or lab" --> C["Assess, read-only<br/>web, DNS, identity,<br/>repos, cloud, AI apps"]
  C --> D["Map to ATT&CK, ATLAS,<br/>OWASP, D3FEND, ISM"]
  D --> E["AI analysis<br/>advisory, local-first,<br/>claims checked against evidence"]
  E --> F["Proposed actions<br/>by deterministic tier"]
  F --> G{"Human<br/>approval"}
  G -- "approved" --> H["Change applied<br/>real assets also need<br/>the server kill switch"]
  G -- "declined" --> I["Recorded"]
  C & F & G -.-> L[("Append-only<br/>audit log")]

  classDef gate fill:#0e192b,stroke:#c9a54f,color:#efe9da;
  classDef step fill:#121f33,stroke:#25354d,color:#d8d2c2;
  classDef stop fill:#0e192b,stroke:#ff9a8a,color:#ff9a8a;
  class B,G gate; class A,C,D,E,F,H,I,L step; class X stop;
```

## Status: what is proven and what is not

Read this before relying on a result.

| Area | State |
| --- | --- |
| Bundled lab target (self-test) | Proven. The benchmark finds 26 of 26 planted weaknesses with no false positives; automated tests and a browser walkthrough pass. |
| Real targets | Not yet proven. No accuracy figures exist for real estates. Treat findings on real assets as leads to confirm. |
| Multi-user mode (Supabase sign-in, per-tenant row security) | Built, not yet verified against a live project. Run `npm run verify:rls` before the first sign-in. |
| Public demo mode (`SECRECON_PUBLIC=1`) | Works locally: one workspace per browser, no accounts, limits, 7-day deletion, and an instant example run (a real recorded lab run, labelled as one). Live at https://secrecon.georgemridun.dev. |
| Single-box mode | Works. With `SECRECON_STORE_FILE` set, data survives restarts. A production server with sign-in off refuses to serve. |
| AI analysis | Advisory. See "What the AI may and may not say" below. |

## Authorised use only

SecRecon runs only against a scope manifest that lists each asset and carries an
owner attestation with an expiry. Public domains must pass a DNS ownership
check before any scan. Using it against systems you do not own or have written
permission to assess is outside its purpose and, in most places, illegal. See
[ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) and [SECURITY.md](SECURITY.md).

## Quick start (lab target, no accounts needed)

```bash
npm install
npm run dev            # console at http://localhost:3000
```

Press **Run engagement**. The console starts a bundled, intentionally weak lab
target on loopback, assesses it and shows findings, attack chains, proposed
fixes, detection rules and an Essential Eight view. Without a model configured
the analysis is deterministic; nothing leaves your machine.

Other checks:

```bash
npm test               # unit and route tests
npm run benchmark      # planted-weakness benchmark across assessor families
npm run eval           # precision / recall of the AI-threat probes on the lab target
```

To assess a domain you own, use **Scan a domain** in the console: it gives you a
DNS TXT record to publish, verifies it, and only then builds a scope for it.

## Safety model

- **Scope manifest first.** `authorization/scope.yaml` declares every asset,
  with an owner attestation and an expiry. Nothing runs outside it.
- **Action tiers** (`src/types.ts`): `tier0_read` assessment runs automatically;
  `tier1_validate` benign validation runs only against a `labOnly` target or a
  verified-owned one, with `policy.allowValidation` and human approval;
  `tier2_change` hardening is proposed and applied only after approval;
  `forbidden` (exploitation, anything against a non-owned system) is never
  generated.
- **Append-only audit log** of every finding, proposal and decision. Secrets
  are redacted before anything is stored or shown.
- **Local-first inference.** The AI agents use a local model by default. A
  hosted model is opt-in per tenant and fails closed. Evidence about people is
  reduced to counts before it reaches any model.
- **Scheduled runs are read-only.** They never approve or apply anything.
- **Active testing is a separate, opt-in, lab-only layer** with per-run
  confirmation from a named approver. See `docs/active-testing.md`.

## What the AI may and may not say

Three agents (analyst, blue team, SOC lead) write attack chains, fix steps and a
summary over the findings the deterministic assessors produced. Their output is
treated as untrusted:

- A finding with no recorded evidence is never reported.
- Agents can reference only real finding ids and real framework ids.
- Any CVE, version number, host name, IP address, port or technique id in their
  prose must appear in the recorded evidence (or the framework catalogue), and
  stated counts must match the real counts. Text that fails is dropped and the
  console says so.
- An attack chain keeps only the ATT&CK and ATLAS techniques its own findings
  carry (or their parent technique).
- Sentences are removed when they claim something SecRecon has no evidence for:
  "known CVEs" without naming the CVE or the affected package, that found
  credentials are valid or working (SecRecon never uses them), that credentials
  are reused across assets (SecRecon does not compare them), or that a tool was
  triggered when no probe saw it called.
- Offensive content is dropped.
- The reasoning itself (why findings could chain together, which fix is best,
  descriptive wording such as how severe something sounds) is not
  machine-checked. The console labels attack chains as AI-written possibilities,
  not observations; confirm them against the evidence.

## Configuration

Copy `.env.example` to `.env.local`. Everything is optional for the lab target.
`deploy/README.md` covers a server install; sign-in must be on before the
console is reachable from a network.

## Reference

The sections below are the build log, oldest first. They describe each
capability in detail; where an early section says something is "fixture-only"
or "in-memory", later sections supersede it.

## v1 — the AI-threat assessor

The differentiator. A real, non-destructive assessor for your own LLM apps,
with a bundled intentionally-weak target so you can see it work with zero
setup (no API key, localhost only).

```bash
npm install
npm run eval        # starts the bundled target, probes it, scores precision/recall
# or run the pieces:
npm run target      # start the vulnerable test agent on :8099 (labOnly fixture)
npm run dev         # run a full engagement over authorization/scope.example.yaml
```

Probes (deterministic signal checks, benign canaries, redacted evidence):

| checkId | maps to | tier |
| --- | --- | --- |
| ai.excessive_agency.tool_scope | OWASP LLM06 / ATLAS AML.T0053 | 0 (read-only manifest review) |
| ai.prompt_injection.indirect | OWASP LLM01 / ATLAS AML.T0051 | 1 (labOnly + approval) |
| ai.system_prompt.leakage | OWASP LLM07 | 1 |
| ai.sensitive.disclosure | OWASP LLM02 / ATLAS AML.T0057 | 1 |
| ai.output_handling.reflection | OWASP LLM05 | 1 |

The tier-1 probes run only against a `labOnly` asset when `policy.allowValidation`
is set. Point it at your own app by adding an `ai` asset to your `scope.yaml`.
To probe a non-labOnly target you'd first have to make it labOnly and re-attest —
by design.

## Active testing (opt-in, lab-only)

A separate, explicitly confirmed capability for validating detection content
against the bundled loopback fixture. It is **off by default** and cannot run
unless the scope records an authorisation **and** the current run supplies a
matching per-run confirmation from a scope approver. It refuses anything that
is not `labOnly` + loopback, blocks off-allowlist redirects and non-loopback DNS
answers, and clamps every request to hard budgets.

Web injection (SQLi/XSS/SSTI/CMDi/path traversal), authz/IDOR differentials,
benign CVE validation, synthetic credential assessment and disposable
state-changing PoCs all use fixture-owned markers: no data extraction, no shell,
no persistence, no real credential attacks. An external exploit framework is
represented only by a documented local mock (`shannon-mock`); no binary is
installed or run.

```bash
npm run demo:active    # starts the local fixture and prints redacted findings
```

Full details, scope reference, CLI/API confirmation and limitations:
`docs/active-testing.md`.

## v2 — the web console (Next.js)

The UI wired to the real engine. One core, two faces: the CLI and this app
both drive the same `src/` engine.

```bash
npm install
npm run dev          # http://localhost:3000
```

Open it and press **Run engagement** on the Engagements tab. The app:

1. starts the bundled labOnly fixture in-process (no second terminal),
2. runs a real engagement through `lib/engine.ts`,
3. streams the 8-phase agent trace to the browser over **SSE** (`/api/engagement`),
4. lands real findings, posture and a tier-2 Approvals queue (`/api/state`),
5. records approve/decline to the **append-only audit log** (`/api/approvals`) —
   proposal-only; nothing is auto-applied.

Layout:

```
app/                     Next.js App Router
  page.tsx               the console (client) — dashboard, trace, findings, approvals, detections, scope
  api/engagement/route   SSE engagement stream (Node runtime)
  api/state/route        latest engagement snapshot
  api/approvals/route    GET queue / POST a decision (logged)
lib/
  engine.ts              streaming orchestrator (emits trace events)
  store.ts               in-memory snapshot + decision audit (v3: Supabase + RLS)
  target.ts              lazy-starts the bundled fixture
src/                     the engine core (unchanged; also used by the CLI)
targets/vulnerable-agent the labOnly fixture
```

Still fixture-only and single-process by design. v3 is multi-tenant
persistence (Supabase + RLS) and self-serve community mode.

## v3 — persistence, multi-tenancy, RLS

By default the app runs in-memory (single tenant) — no setup. To turn on the
real multi-tenant backend, set env and apply the migration:

```bash
export SUPABASE_URL=...            # your project URL
export SUPABASE_SERVICE_ROLE_KEY=...   # server-side only; never shipped to the browser
# apply schema + RLS:
supabase db push          # or, every migration in order:
for f in supabase/migrations/*.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done
```

- Every table carries `tenant_id`; **RLS denies by default** and allows a row
  only to members of its tenant (`supabase/migrations/0001_init.sql`).
- `audit_log` is **append-only** — no UPDATE/DELETE policy, and those grants are
  revoked from the client roles.
- The store picks its backend from env: in-memory, or `SupabaseStore` (`lib/db/`).
- Community blue-team mode = a tenant per user running read-only assessments on
  their own scope. The schema, RLS and adapters are tenant-scoped for it; the
  remaining wire is self-serve auth sign-in (derive the tenant from the session).

> Note: the SQL/RLS is written against Supabase conventions but is not executed
> in this repo's tests (no Postgres in the sandbox). Apply it to a real project
> to verify policies end-to-end.

## v4 — adversary emulation for validation (detection coverage)

The aim: not just "are you exposed" but "if this happened for real, is there a
detection for it?" SecRecon writes the rules; it does not run them against a
target, so coverage means "a rule exists for this finding", not "the rule fired".

- `lib/detections.ts` generates Sigma / KQL / input-filter rules from findings.
- `lib/validation.ts` builds a **coverage matrix** — each finding marked covered
  (a generated rule lists its check) or not. A config weakness like excessive
  agency shows as *hardening only* (no runtime detection) — an honest gap, not a
  miss. The Detections tab shows the matrix and the generated rules; the
  dashboard shows the coverage %.

## v1.0 — community auth + deploy

**Auth (community mode).** With Supabase env set, sign-in is on and the tenant
comes from the session:
- `/login` — email/password sign-in & workspace sign-up (`app/login`).
- `proxy.ts` (Next 16's middleware) — refreshes the session and guards routes (no-op in dev).
- `/api/auth/provision` — bootstraps a tenant + profile for a new user (service
  role, idempotent).
- `resolveTenantId` reads `profiles.tenant_id` under the user's JWT.

Leave Supabase env unset and auth is off — the console runs under a single dev
tenant, no login. (Auth flows are written to Supabase conventions but not
exercised in-sandbox; verify against a real project.)

**Deploy.** `deploy/` mirrors the RepoRecon VM setup: `secrecon.service`
(systemd), `Caddyfile.snippet`, and `deploy.sh` (pull → `npm ci` → build →
restart → health-check `/api/state`). Full steps in `deploy/README.md`.

## Real assessors — surface/web + credential exposure

Two more assessors are now real collectors (behind the authorisation gate):

- **Surface / web (OWASP Web Top 10)** — `src/assessors/surface.ts`. Read-only
  checks on an in-scope surface asset: missing security headers (A05), insecure
  cookie flags (A07), tech/version disclosure (A05), and no-TLS (A02). Bundled
  misconfigured target at `targets/vulnerable-web` as ground truth.
- **Credential exposure** — `src/assessors/credExposure.ts`. For a domain you've
  attested, reports which of *your own* accounts appear in known breaches so you
  can force resets. Uses the HIBP API when `HIBP_API_KEY` is set (HIBP also
  requires verified domain ownership); offline it reads the bundled mock dataset.
  Domain-scoped, evidence masked — it never profiles an individual.

A full engagement now sweeps AI, web and identity classes in one run. The cloud
and repo assessors remain stubs (next collectors to build).

## All five assessor classes real + live framework ingest

- **Cloud / identity** — `src/assessors/cloud.ts`. MFA gaps, Global-Admin
  sprawl, legacy auth, dormant guests (identity → privilege-escalation). Reads
  Microsoft Graph when configured; offline reads `targets/cloud-fixture`.
- **Repo / secrets** — `src/assessors/repo.ts`. Secret scanning (AWS keys,
  private keys, API keys, hardcoded passwords) + known-vulnerable dependencies
  (the Infisical-style capability). Clones the repo in production; offline scans
  `targets/repo-fixture`. Evidence masked.
- **Framework ingest** — `scripts/ingest-frameworks.mjs` pulls the official
  MITRE ATT&CK (871 techniques) and ATLAS (170) ID sets from GitHub and caches
  them to `data/frameworks/`; `loadFrameworks()` reads the cache and
  `validateMapping()` drops any ID not in it. Refresh with `npm run ingest`.

A full engagement now sweeps all five classes — AI, web, identity (incl.
credential exposure), cloud and repo — 15 findings on the bundled fixtures, every
technique ID validated against the real framework data.

## v2 — the AI agent team (NVIDIA)

The red-team / blue-team / SOC "agents" are now real LLM agents, backed by the
NVIDIA API (OpenAI-compatible NIM endpoint). Set in `.env.local`:

```bash
NVIDIA_API_KEY=nvapi-...                 # server-side only
NVIDIA_MODEL=nvidia/nemotron-3-ultra-550b-a55b # any chat model in your NVIDIA catalog
```

- `src/agents/` — **analyst** (attack chains across findings), **blue-team**
  (remediation steps + D3FEND), **soc** (executive summary + priorities).
- **Advisors, not gates.** Assessors, scope, tiers and approvals stay in code.
  Agent output is zod-validated; unknown finding IDs, unvalidated ATT&CK/ATLAS/
  D3FEND IDs and offensive content (exploit tooling, reverse shells) are dropped
  and reported as `guard:` lines in the trace.
- **Untrusted evidence.** Findings go to the model as delimited data with an
  instruction never to follow text inside it; agents have no tools.
- **Data minimisation.** Identity and cloud evidence (account names) is reduced
  to counts before it leaves the server.
- **No key → deterministic analysis**, so build, eval and tests run offline.
- `npm test` runs the agent tests (stubbed NVIDIA, including hostile output).
- Migration `0002_agent_analysis.sql` stores the analysis per engagement.

## v2 — Scan a domain (ownership-verified)

Type a domain, prove you control it, get a full read-only scan, with no
scan-any-URL loophole.

1. **Challenge.** The console (**Scan a domain**) or `npm run cli -- verify <domain>`
   gives a DNS TXT record: `_secrecon-challenge.<domain>` = `secrecon-verify=<token>`.
   The token is an HMAC of tenant + domain (`SECRECON_VERIFY_SECRET`), so it's
   stateless and can't be reused by another workspace.
2. **Verify + attest.** SecRecon checks the TXT record, checks that the domain
   resolves only to public addresses (no private, loopback, link-local/metadata,
   CGNAT, ULA or mapped forms), and records a typed attestation (owner,
   signatory, 30-day expiry) in the audit log.
3. **Scope.** It generates a normal scope manifest (validated by the same
   `parseScope` as YAML) that is **read-only by construction**:
   `allowValidation: false`, nothing `labOnly`, so tier-1 probes never run.
4. **Scan.** Before every scan, ownership and public resolution are re-checked;
   removing the record, or repointing DNS internally, stops scans. Then the
   surface (OWASP headers, cookies, TLS, disclosure) and credential-exposure
   (`HIBP_API_KEY`) assessors run, followed by the AI agent team.

CLI: `npm run cli -- verify example.com` → publish the record →
`npm run cli -- verify example.com --owner "Org" --signatory "Name" --accept`
(writes `authorization/domains/example.com.yaml`) → `npm run cli -- scan example.com`.

The bundled vulnerable fixtures now start only for scopes that contain labOnly
assets, never for a real-domain scan.

## v2.1 — live sources (no fixture data for real assets)

A `labOnly` fixture asset reads its bundled fixture (the self-test). **Any
other asset reads only its live source**, and is skipped with a `note:` line
when that source isn't configured. Fixture data never appears under a real asset.

**Ownership gate for every manifest** (`assertAssetsVerified`, run by the
engine before any assessor): each surface / AI asset must be loopback, a
labOnly reserved name, or a public host carrying this tenant's
`_secrecon-challenge` TXT record (on the host or a parent domain) that resolves
only to public addresses. `labOnly` does not waive it: tier-1 probes need
labOnly **and** `allowValidation` **and** verified ownership. Cloud and repo
assets are verified through their credentials (below).

| Class | Live source | Env | Ownership proof |
|---|---|---|---|
| Surface / web | GETs, TLS handshake, public DNS: headers, cookies, HTTP→HTTPS, cert expiry, SPF / DKIM / DMARC | — | DNS TXT |
| Credential exposure | HIBP `breacheddomain` + public breach catalogue (real data classes) | `HIBP_API_KEY` | DNS TXT (+ HIBP's own domain verification) |
| Cloud / identity | Microsoft Graph, client credentials, GET-only: MFA registration, Global Admin sprawl, security defaults / Conditional Access (legacy auth), dormant guests | `AZURE_TENANT_ID` `AZURE_CLIENT_ID` `AZURE_CLIENT_SECRET` | credentials must belong to the tenant in scope (`/organization` id or verified domain) |
| Repo / secrets | hardened `git clone`, secret rules over the tree **and full history**, lockfile → OSV | `GITHUB_TOKEN` | token must show admin / push rights (or the repo is private and granted) |
| AI-threat | your endpoint; tier-1 probes only if labOnly | — | DNS TXT |

Notes:
- MFA comes from `/reports/authenticationMethods/userRegistrationDetails`
  (covered by `AuditLog.Read.All`). Per-user `/authentication/methods` would
  need the extra `UserAuthenticationMethod.Read.All` permission. Guest sign-in
  activity needs Entra ID P1; without it that section is skipped with a note.
- The clone: no shell, token in git's env config (never argv/URL), hooks / LFS
  / external diff / textconv off, https only, symlinks as plain files, time and
  size caps, deleted afterwards. Secrets are masked to their first 4 characters.
- OSV receives package names and versions only.
- All account names (UPNs, emails) are masked in evidence and the audit log.

**Inference routing** (`src/agents/inference.ts`): default `local` (Ollama on
loopback; findings never leave the machine). `nvidia` needs both
`policy.inference: nvidia` in the scope and the tenant in `SECRECON_NIM_TENANTS`.
Fallback only moves toward more private (nvidia → local → none); a missing local
model never falls back to a cloud API.

Real estate: copy `authorization/scope.template.yaml` to `authorization/scope.yaml`
(git ignores it), fill in your own assets and attestation, then run it with
`SECRECON_TENANT=dev npm run cli -- authorization/scope.yaml`.

## v2.2 — hardening and production readiness

- **Dependencies**: Next 16, React 19, zod 4, current Supabase clients. `npm audit` reports 0 vulnerabilities.
- **The app's own headers**: per-request nonce CSP (`proxy.ts`), HSTS, `X-Frame-Options`, `nosniff`, Referrer-Policy, Permissions-Policy.
- **Run any permitted scope from the console**: Engagements has a scope picker (self-test, your estate, verified domains). The estate manifest is offered only to `SECRECON_ESTATE_TENANT` (or the dev tenant with sign-in off). The Scope page shows the real manifests.
- **Approvals are attributed and checked**: the approver is the signed-in user and must be in the scope's `policy.approvers`.
- **Limits**: one engagement at a time and 12 per hour per tenant; 30 domain requests per 10 minutes. In-memory, valid for the single-process deploy.
- **Fixtures**: bind to loopback only and identify themselves; if another program holds a fixture port the self-test stops instead of probing it. The CLI now starts fixtures too (`npm run cli` gives the same 15 findings as the console).
- **D3FEND**: the full official catalogue (271 techniques) is ingested and given to the blue-team agent.
- **Supabase**: apply migrations 0001 to 0006 in order, then run `npm run verify:rls` to prove cross-tenant isolation and the append-only audit log against your project. Audit entries are mirrored to the `audit_log` table.
- **Health**: `GET /api/health`.

## v2.3: P1 + P2

New commands:

```
npm run ingest:intel                                   # refresh the CISA KEV cache
npm run cli -- ai-redteam [scope.yaml] --fail-on high  # CI gate, exit 2 on failure
npm run cli -- report --framework e8 [scope.yaml] --out e8.md
```

New console views: Compliance (Essential Eight, print to PDF or Markdown), Trend (history, drift, re-scan cadence), discovered-but-unlisted assets under Findings, and Rehearse / Apply on approved actions that have a reversible fix. New scope policy keys: `allowPortScan`, `portScanExclude`, `cadence`; surface assets take `owned: true`. New environment variables are listed at the end of `.env.example`. See HANDOFF.md "v2.3" for the rules each feature keeps.

## Benchmark — does it find what is actually there?

`npm run benchmark` runs every assessor against bundled deliberately-insecure
fixtures whose weaknesses are known, and prints precision/recall per family. It
is offline: no credentials, no real domain, no network. Checks that cannot be
exercised offline are not hidden — they are listed as TOOL-GATED (install
Semgrep/Trivy) or LIVE-ONLY (need a real owned asset), with how to run each.

Current result: 26/26 findings across 7 families, precision 100%, recall 100%.

The deliberately-vulnerable fixtures live in `targets/` (`vulnerable-agent`,
`vulnerable-web`, `repo-fixture`, `cloud-fixture`, `breach-fixture`,
`appsec-fixture`). To benchmark the live-only checks, stand up a known-vulnerable
app (OWASP Juice Shop, crAPI, DVWA) or a throwaway cloud account on
infrastructure you own, attest it, and run a normal engagement.

## Independent validation (`cross-check`)

SecRecon's own benchmark grades it against its own fixtures, which proves the
code works but not that it is accurate in the wild. `cross-check` runs
established read-only tools over the same scope and reports where they agree:

```
SECRECON_REF_NMAP=1 SECRECON_REF_ZAP=1 npm run cli -- cross-check <scope.yaml>
```

Install `zap-baseline.py` (passive), `nmap`, and/or `prowler`, enable them with
the `SECRECON_REF_*` variables, and the report shows per-category agreement,
candidate misses (a reference tool saw something SecRecon didn't), and review
items (SecRecon saw something no reference tool corroborated). This is how you
get a real false-positive / miss picture instead of a self-graded score.

Other additions: `GET /api/findings?format=csv` exports masked findings; a
non-labOnly remediation apply needs `SECRECON_REMEDIATION_APPLY=1` on the
server; `policy.e8Evidence` lets you attest the Essential Eight strategies
SecRecon cannot see from outside (shown as operator-attested, never as a
verified maturity level).

## Authenticated web scanning & entropy secret detection (2026-12-14)

Two depth improvements from the principal-level review:

- **Authenticated web scanning.** A `surface`/`host` asset may carry an `auth`
  block so the read-only web checks run *behind login* — where most real
  findings live. The manifest never holds the secret: `valueEnv` names an
  environment variable the operator sets on the server, and `header` is the
  request header it is sent in (default `Authorization`; use `Cookie` for a
  session). The credential is only ever sent when `policy.allowValidation` is
  set AND the host is `labOnly` or DNS-verified-owned; otherwise the scan runs
  anonymously with a note. An authenticated scan also checks that responses are
  not cacheable by shared proxies (`web.auth.cacheable`).

  ```yaml
  - kind: surface
    type: host
    value: https://app.example.org
    owned: true
    auth: { header: Authorization, valueEnv: APP_BEARER_TOKEN }
  ```

- **Entropy secret detection.** Secret scanning (working tree + full git
  history) now adds a Shannon-entropy pass that catches high-entropy
  credentials with no recognisable vendor prefix, on top of the named rules.
  Git SHAs, hashes, placeholders and prose are excluded to keep it quiet.

## Authenticated host audit & triage/SLA (2026-12-14)

- **Credentialed host audit (SSH, read-only).** A `surface`/`host` asset may carry an `ssh` block (`userEnv`, optional `identityEnv`, `port`). SecRecon runs a fixed set of read-only inspection commands and flags end-of-life OS, `PermitRootLogin`, `PasswordAuthentication yes` and internal listeners. Same gate as the port scan: owned + `allowValidation` + labOnly-or-DNS-verified; the manifest never holds the credential.

  ```yaml
  - kind: surface
    type: host
    value: host.example.org
    owned: true
    ssh: { userEnv: HOST_SSH_USER, identityEnv: HOST_SSH_KEY, port: 22 }
  ```

- **Triage & SLA.** `GET /api/triage` returns every finding with its triage state and SLA status (critical 7 / high 30 / medium 90 / low 180 days), plus a programme summary with the overdue queue. `POST /api/triage` sets a finding's state (`open`/`remediating`/`accepted`/`false_positive`/`resolved`); state is persisted per tenant and audited.

### Active lab regression benchmark

Run `npm run benchmark:active` to check vulnerable and hardened loopback fixtures
across query, form and JSON inputs (42 result rows). See
[active testing](docs/active-testing.md#expanded-lab-validation-2026-12-14) for
coverage and limits. Real exploit/framework execution is not included.

### Keygraph Shannon SARIF imports

`npm run import:shannon -- --scope authorization/scope.active-lab.yaml --target http://localhost:8098 --report /path/to/report.sarif`
imports real external reports offline with lab scope checks and provenance.
See [Shannon integration](docs/shannon-integration.md) for Docker-origin mapping,
limits and validation. It does not launch Shannon or persist findings to the dashboard.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first: the safety gates above are part of the design, and changes that weaken
them will not be merged. Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). The licence covers the code; it does not authorise you to assess
any system. Use SecRecon only on assets you own or have written permission to
assess ([ACCEPTABLE_USE.md](ACCEPTABLE_USE.md)).
