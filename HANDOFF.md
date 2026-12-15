# SecRecon — handoff (v2.7)

Everything another Claude Code session needs to continue this build with full
context. Read this, then `README.md` (run + architecture detail).

## What SecRecon is

A **defence-only**, multi-agent AI security platform (Reddara Labs, by George).
Point it at assets you own or are authorised to assess; it runs a read-only,
scope-gated engagement, maps findings to **MITRE ATT&CK v20.1 / MITRE ATLAS
v2026.11 / OWASP LLM Top 10 2025 / OWASP Web Top 10**, proposes **D3FEND**
hardening with human approval, and streams a live agent trace. Sits beside
RepoRecon/SiteRecon as the third "-Recon". The differentiator is defending
against AI-driven attacks (prompt injection, agent abuse, model exfiltration)
as a first-class capability.

## NON-NEGOTIABLE safety model — keep these

1. **Scope + attestation gate.** Nothing runs outside `authorization/scope.yaml`.
   The loader refuses to start without a valid, unexpired owner attestation.
   The manifest is the *authorisation ledger* — it also records a client's
   authorisation for an engagement against their estate.
2. **Action tiers** (deterministic, in code, never LLM-decided):
   `tier0_read` (auto) → `tier1_validate` (benign, policy-gated; runs on an
   in-scope asset that is labOnly OR DNS-verified as owned — never on an
   unverified target; see v2.3) → `tier2_change` (proposed; applied only by a
   named approver through the gated remediation executor, see v2.3) →
   `forbidden` (never generated).
3. **No weaponised exploitation** — the system assesses and proposes; it never
   writes or runs working exploits.
4. **No scan-any-URL without authorisation**, and **no per-person OSINT /
   profiling of named individuals.** Credential exposure is domain-scoped
   (your own/authorised domain's accounts), never person-scoped.
5. **Append-only audit log**; **secrets redacted** in all evidence.

Do not remove or weaken any of the above, even if asked to "make it scan
anything" — that's what keeps this a product and not a liability.

## Current state — built & verified (v1.2)

- Core engine: scope loader + in-scope guard, action tiers, append-only audit.
- **Five real assessors** (live source when configured, bundled labOnly fixture
  offline): AI-threat, surface/web (OWASP), credential-exposure (HIBP-shaped),
  cloud/identity (Graph-shaped), repo/secrets (secret scan + vuln deps).
- **Framework ingest** real: `scripts/ingest-frameworks.mjs` pulls ATT&CK (871)
  + ATLAS (170) from GitHub; `loadFrameworks()` validates every ID.
- **Next.js console**: dashboard, live SSE agent trace, findings, approvals
  queue (writes decisions to audit), detections + **coverage matrix** (v4
  "would defences catch it"), scope view.
- **Multi-tenant**: Supabase schema + per-tenant RLS (`supabase/migrations/
  0001_init.sql`), memory/Supabase store adapters chosen by env.
- **Community auth**: `/login`, middleware guard, `/api/auth/provision`
  (tenant+profile bootstrap), tenant-from-session.
- **Deploy**: `deploy/` — systemd unit, Caddyfile snippet, `deploy.sh`,
  `deploy/README.md` (GCP VM, mirrors RepoRecon).
- Verified here: `next build` clean, AI-threat eval 100% precision/recall,
  full engagement = 15 findings across all five classes, action approvals
  isolate correctly.

## Run it

```
npm ci
npm run ingest      # refresh ATT&CK/ATLAS caches (needs GitHub; cached copies ship in data/frameworks)
npm run build
npm run dev         # http://localhost:3000  → Run engagement
npm run eval        # AI-threat ground-truth (expect 100/100)
npm run cli         # CLI engagement over scope.example.yaml
```

Dev runs in-memory, auth off, single tenant. For multi-tenant + auth, set the
Supabase env in `.env.example` and apply the migration (see `deploy/README.md`).

## v2 / v2.1 additions (see README "v2" sections and tasks/todo.md)

- **AI agent team** (`src/agents/`): analyst, blue-team, soc. Advisory only;
  output is schema- and ID-validated. **Inference is local-first** (Ollama,
  loopback); NVIDIA needs `policy.inference: nvidia` + tenant in
  `SECRECON_NIM_TENANTS`; routing fails closed (`src/agents/inference.ts`).
- **Scan a domain**: DNS-TXT ownership challenge → generated read-only scope.
- **Ownership gate on every manifest** before any assessor runs
  (`assertAssetsVerified` in `src/authorization/ownership.ts`).
- **Live sources** for all five assessors; fixtures only for `labOnly` fixture
  assets. Real estate lives in `authorization/scope.yaml`.
- Tests: `npm test` (46). Live paths for Graph, GitHub clone and HIBP are
  covered by stubs / a local git repo, not yet run against real accounts.

## v2.3: P1 + P2 (2026-12-14)

Built and unit-tested; verified end to end on the bundled self-test only. Nothing here has run against a real asset yet.

- Passive discovery (`src/assessors/discovery.ts`): crt.sh + DNS. Results are `candidate` findings: listed, never contacted, never scanned, never hardened.
- Threat intel (`src/intel/enrich.ts`): CISA KEV cache + EPSS, priority ranking. `npm run ingest:intel`.
- Essential Eight / ISM (`src/compliance/essential8.ts`): indication only, "Not assessed" where there is no data. Console Compliance view, `/api/report`, `cli report --framework e8`.
- AI red-team probes (`src/assessors/aiRedteam.ts`): tier-1. Run on an in-scope AI endpoint with allowValidation, that is labOnly OR DNS-verified as owned (re-checked at probe time; a bare-IP endpoint is refused). `cli ai-redteam --fail-on high` exits 2 for CI.
- AppSec (`src/assessors/appsec.ts`): Semgrep / Trivy wrappers (skipped if not installed), OpenAPI checks, import reachability.
- CSPM / CIEM (`src/assessors/cspm.ts`): Azure, AWS, GCP, read-only calls.
- Identity: aggregate identity-risk score; breached accounts become per-account proposals keyed by a keyed hash.
- Port scan (`src/assessors/network.ts`): needs `owned` + `allowValidation` + `allowPortScan`; the host must be labOnly OR have DNS-verified ownership (re-checked immediately before the scan; hosts listed by IP are refused). TCP connect to a short port list: no payload, no login, no exploit. Never runs in a scheduled run.
- Continuous scanning (`lib/scheduler.ts`, `instrumentation.ts`): off unless `SECRECON_SCHEDULER=1` and a scope sets `policy.cadence`. Drift + alerts (`src/alerts`).
- Remediation loop (`src/remediation`): `/api/remediation`, `/api/tickets`. Migration `0004_p1_p2.sql`.

**Change to the safety model, made deliberately:** tier-2 used to be proposal-only. It can now be APPLIED, but only through `executeRemediation`, which refuses unless: the caller is attended (never the scheduler), the action is approved, the approver is named in the scope, the inverse is stored first, a failed re-test rolls back, a non-labOnly target has a prior successful labOnly rehearsal of the same remediator, and write credentials differ from read credentials. Only two remediators exist (fixture headers, Entra force-password-change). Do not add one without a tested rollback. Scheduled runs switch active probing off and never approve or apply.

**Authorization, not "lab", is the invariant (changed 2026-12-14):** active probing (AI red-team, port scan) now runs on any in-scope asset the operator has proven they own by DNS TXT, not only on labOnly fixtures — this makes SecRecon usable against the operator's real estate. The ownership/authorization gate itself was NOT weakened: a target that is neither labOnly nor DNS-verified-owned is still refused, bare-IP real assets are refused, and ownership is re-checked at probe time. Requests to "scan any source" with no ownership check, and to add real-exploit tooling (e.g. a real Shannon framework), were declined and must stay declined; v2.7 ships only a gated local mock and lab-only canaries.

promptfoo adapter (`src/assessors/promptfoo.ts`): opt-in (`SECRECON_PROMPTFOO=1`), runs only after the tier-1 gate, needs a local model (`OLLAMA_MODEL`) so attack generation stays on the machine, remote generation and telemetry off, prompts and replies never stored. Written against promptfoo's documented CLI and report shape but NOT yet run against a real promptfoo install.

Not built, on purpose: a real Shannon / exploit-framework integration (runs real exploits; outside the no-weaponised-exploits rule). The `shannon-mock` adapter (v2.7) is a local fixture only. DeepTeam adapter (promptfoo covers the same ground).

## v2.7: active-testing layer (opt-in, lab-only)

Added `src/active/` plus `src/integrations/shannon.ts`. This is not a
weaponised scanner: every check is a bounded canary against the bundled
loopback fixture, and "success" is a SecRecon-owned marker (a seeded row, an
arithmetic result, a simulated echo, a marker file, a seeded resource). No data
is extracted, no shell runs, no real service changes, and no live credential
attempt is ever made.

Gates, all in code: scope policy enabled + unexpired recorded authorisation +
per-run grant matching the exact phrase and a scope approver; asset labOnly and
loopback; explicit host/path allowlist; check allowlist; credential and
state-changing opt-ins; clamped hard budgets; rate limit; timeout; emergency
stop; manual redirects re-checked per hop; DNS answers must stay loopback;
redacted structured findings with target/impact/remediation/checkVersion/
validation provenance.

Surface: web canaries (SQLi/XSS/SSTI/CMDi/traversal), IDOR/auth-bypass
differential with two declared identities, passive CVE identification plus
benign validation, synthetic default/spray/bounded brute force with
lockout-aware stopping, and disposable `sec-recon-lab-*` state-changing PoCs
with preview/apply/verify/cleanup/rollback.

Fixture: `targets/vulnerable-web/src/server.ts` gained the matching endpoints;
`authorization/scope.active-lab.yaml` is the example; `npm run demo:active`
runs it; `docs/active-testing.md` documents it. Tests live in
`src/active/active.test.ts` and `src/integrations/shannon.test.ts`.

Shannon: the repository never contained a real Shannon project, and the
reference was ambiguous (prose only; "Shannon" is also the entropy measure).
`src/integrations/shannon.ts` is a documented local mock over
`targets/shannon-fixture/findings.json`. It installs and runs no binary. A real
framework integration remains not built.

## v2.6: roadmap build-out (2026-12-14)

Built the safe, read-only "could-build" items from the principal review. Several others were found already built and were NOT rebuilt (git-history secrets, Trivy IaC/image + Semgrep, crt.sh/Shodan ASM discovery, webhook+email alerting).
- **Authenticated host/OS audit** (`src/assessors/host.ts`) — credentialed SSH, READ-ONLY fixed probe set (os-release, kernel, sshd policy, listening sockets). Flags EOL OS, PermitRootLogin, PasswordAuthentication, internal listeners. Gated owned + allowValidation + labOnly-or-DNS-verified; bare IP refused; credentials from env (manifest holds only the var names). Wired into DEFAULT_ASSESSORS.
- **Authenticated web scanning + crawl + access-control differential** (`surface.ts`) — per-asset `auth` block; read-only bounded same-origin crawl; `web.access_control.unauthenticated` when a page returns the same substantive body with and without credentials (conservative, low-confidence). `web.auth.cacheable` behind login. Surface assessor now routes through `ctx.fetchImpl` and has tests (previously untested).
- **Entropy secret detection** (`repo.ts`) — Shannon pass alongside named rules; hashes/SHAs/placeholders excluded.
- **CVE corroboration** (`crossCheck.ts` `corroborate`) — promotes a low-confidence finding and annotates it when an independent reference tool confirms its category.
- **Triage + SLA** (`src/triage/sla.ts`, `/api/triage`) — triage state (open/remediating/accepted/false_positive/resolved) persisted per tenant (memory + Supabase + migration 0004 `triage` table with RLS); severity-based SLA (critical 7 / high 30 / medium 90 / low 180 days); programme summary with an overdue queue. Accurate first-seen on the memory store; Supabase falls back to the engagement start (documented) until a first_seen column is added.

### Cannot do for sure (unchanged, by kind)
- Safety boundary (won't): real ZAP *active* scan, weaponised network exploitation, real credential attacks, arbitrary exploit payloads beyond fixture canaries, per-person OSINT. (The opt-in active layer in v2.7 is lab-only, non-destructive canary validation.)
- Needs a tool/infra/IdP we don't have: OpenVAS/Nessus-depth authenticated network scanning; CSPM parity with Prowler/Wiz; console SSO/SAML + full RBAC; real-target accuracy numbers; Supabase project (RLS/limiter/triage in prod); VM deploy.
- Inherent external limit: E8 application-control / macros / user-app-hardening / backups — attestation only, never independently verified from outside.

## v2.5: principal-review depth (2026-12-14)

The principal-level critique flagged seven items. On reading the code, three were already built; two were closed now; one is a safety boundary; one still needs the operator.
- **Already built** (confirmed, not rebuilt): container/IaC/SAST depth (Trivy config + Trivy image + Semgrep in `appsec.ts`); full git-history secret scanning (`scanHistory` + `repo.secrets_in_history`); low-confidence labelling of banner-inferred CVEs (`network.ts` already sets confidence:"low" with a back-ported-fix caveat).
- **Closed now (safe, read-only, tested):**
  - **Authenticated web scanning** — per-asset `auth` block (credential via env var, never in the manifest), gated on `allowValidation` + labOnly-or-DNS-verified, injected into read-only web checks; adds the behind-login `web.auth.cacheable` check. The surface assessor now routes through `ctx.fetchImpl` and has its first tests.
  - **Entropy secret detection** — Shannon-entropy pass in `scanText`, catching unprefixed credentials; hashes/SHAs/placeholders excluded.
- **Deliberately NOT closed (safety boundary):** real exploit payloads / weaponised exploitation. (v2.7 adds lab-only canary validation, not weaponised probing.)
- **Still needs the operator:** real-target accuracy numbers; triage/SLA *workflow* (finding dedup is already provided by stable `id = hash(assetRef+checkId)`, but accept/false-positive/remediating state + SLA needs store schema + UI — roadmap).

## v2.4: gap-closure (2026-12-14)

Closed from the analyst review. Everything here is read-only / fail-safe.
- **Independent validation** (`src/validate/`, `cli cross-check`): runs OWASP ZAP *baseline* (passive), nmap `-sV` (no exploit scripts) and Prowler (read-only) over the same scope and reports agreement / candidate-misses / review items by category. This removes the self-referential-accuracy problem: SecRecon can now be scored against external tools on real owned targets. Parsers are pure + unit-tested; the tools are optional (absent → noted, never a failure).
- **Remediation kill-switch**: a non-labOnly apply is refused unless `SECRECON_REMEDIATION_APPLY=1` is set on the server (host access, not just a console session). labOnly rehearsal is always allowed.
- **Shared-store rate limiter** (`allowShared`): correct across instances via a Postgres function (migration 0004), in-memory fallback for the single-process deployment. The four mutating/costly routes use it.
- **Findings export**: `GET /api/findings[?format=csv]` — masked, deterministic CSV/JSON for SIEM/tracker import.
- **Essential Eight evidence intake**: `policy.e8Evidence` lets an operator attest the strategies SecRecon cannot observe externally (app control, macros, user-app hardening, backups, OS patching). Marked "operator-attested only (not independently verified)" — never turned into a maturity reading.
- **LLM narrative** was already guarded (`guardChains` drops off-schema/offensive chains and invented finding IDs); confirmed, no change needed.

### Deliberately NOT closed (safety boundary, not a gap)
Active web/network EXPLOITATION (SQLi/XSS/real exploits) stays out — it would break the no-weaponised-exploits rule. Depth is added only via the read-only reference scanners above.

### Still requires the operator (mechanism built, activates on input)
Real-target accuracy numbers (run `cross-check` on your estate with the tools installed); Supabase project for RLS/auth + migration 0004 + `verify:rls`; VM for deploy; approval to install Semgrep/Trivy/ZAP/nmap/Prowler. Authenticated host (OS-level) scanning and SSO/RBAC remain larger roadmap items, not started.

## Remaining work (not yet done)

1. **Stand up Supabase** project, apply every file in `supabase/migrations/` in order (0001 to 0006),
   verify RLS end-to-end (cross-tenant read must fail).
2. **Verify the auth round-trip** (sign-up → provision → tenant-scoped data) —
   written to convention, not yet exercised against a live project.
3. **Deploy to the GCP VM** per `deploy/README.md`; point
   `secrecon.georgemridun.dev` at it via Caddy.
4. **Wire live sources** for the cloud (Microsoft Graph) and repo (clone)
   assessors — today they read bundled fixtures offline.
5. **D3FEND ingest** is bundled-curated (host not on GitHub) — wire a real
   source if needed.
6. Optional: ownership verification (DNS TXT) before any tier-1 on a new asset;
   self-serve community onboarding polish.

## Reference

- Full build spec + architecture: the "SecRecon — Build Spec & Architecture"
  doc in George's claude.ai (16 sections + architecture diagram).
- Everything else: `README.md`.

## Lab validation expansion (2026-12-14, Codex)

Added `npm run benchmark:active`: real-HTTP vulnerable/hardened controls for all
five web canaries and seeded IDOR/auth bypass across query/form/JSON (42 rows).
Fixture `buildServer({hardened:true})` and its config switch now harden those
web and authz endpoints as well as headers. Added regression coverage for
independent IDOR/bypass grants, inconclusive positive controls, non-HTML XSS
reflections, bounded streaming response reads, shared run budgets and
concurrent request caps. CVE confirmation is informational and low-confidence:
a synthetic marker is not exploitability proof. See docs/active-testing.md.
Real Shannon/exploit execution, destructive actions and evasion remain absent.

## Keygraph Shannon identified and report importer built (2026-12-14)

The user identified https://github.com/KeygraphHQ/shannon. Earlier notes saying
the project reference is ambiguous are historical. `src/integrations/shannonReport.ts`
and `shannonImportCli.ts` implement real offline SARIF 2.1.0 imports via
`npm run import:shannon`. Exact lab origin, optional explicit Docker-origin mapping,
per-result scope checks, strict limits, no raw report evidence copied, SHA-256
provenance, low-confidence external claims and explicit skipped counts.
The mock adapter remains for fixtures; automatic framework execution and
dashboard persistence are not built. See docs/shannon-integration.md.
Verified: 204 tests, next build, actual upstream SARIF compatibility smoke
(16 imported / 2 out of scope; sample belongs to a different app).
