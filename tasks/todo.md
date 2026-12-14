# SecRecon v2 — tasks

## Phase 1 — Agent layer (NVIDIA)
- [x] 1. NVIDIA client `src/agents/llm.ts`: fetch, timeout, token cap, JSON parse, offline null. Test with stubbed fetch.
- [x] 2. Agent contracts + guards `src/agents/{schemas,guard}.ts`: zod output schemas; drop unknown finding IDs / framework IDs / tiers. Tests incl. hostile output.
- [x] 3. Agents `src/agents/{analyst,blueTeam,soc}.ts` + context builder (redaction, cred counts only). Deterministic fallback.
- [x] 4. Wire into `lib/engine.ts` (Correlate/Defend/Report phases stream agent output) and `src/orchestrator` (CLI). Snapshot carries `analysis`.
- [x] 5. Console: attack chains + remediation steps + SOC summary panels.
### Checkpoint 1: build clean ✅ · eval 100% ✅ · 7 tests ✅ · fake-endpoint e2e ✅ · live NVIDIA ✅ (nemotron-3-ultra: 5 chains, 15/15 remediations, summary, ~2 min)

## Phase 2 — Verified domain one-box scan
- [x] 6. Refactor `loadScope` → `parseScope(obj)` + file wrapper (no behaviour change; tests).
- [x] 7. Ownership challenge: HMAC token, DNS TXT check, SSRF guard (public IPs only). Tests.
- [x] 8. API `/api/domains` (challenge, verify) + generated manifest with typed attestation; audit entries.
- [x] 9. UI "Scan my domain" flow + CLI `verify` / `scan` subcommands.
### Checkpoint 2: build ✅ · 15 tests ✅ · eval 100% ✅ · API/CLI refusals ✅ · live domain e2e ⏳ (needs TXT on georgemridun.dev)

## Phase 3 — Live sources
- [ ] 10. Repo assessor: shallow `git clone` (https only, hooks off, timeout, temp dir cleanup), in-scope only.
- [ ] 11. Cloud assessor: Microsoft Graph client-credentials, read-only endpoints.
- [ ] 12. Atomic Red Team references in coverage matrix (lab-only guidance, not execution).

## Phase 4 — Platform (needs your accounts / approval)
- [ ] 13. Next.js upgrade (critical advisory).
- [ ] 14. Supabase project + migrations + RLS cross-tenant test.
- [ ] 15. Auth round-trip.
- [ ] 16. GCP VM deploy (systemd + Caddy).

## Phase 3 — Live sources (2026-12-14)
- [x] Ownership gate for every manifest (`assertAssetsVerified`), fixture/live split, assessor notes
- [x] Surface: SPF/DKIM/DMARC, HTTP→HTTPS, certificate expiry
- [x] Credential exposure: HIBP live only for verified real domains; real data classes
- [x] Cloud: Microsoft Graph (GET-only), tenant-match check, masked UPNs
- [x] Repo: hardened clone, tree + history secret scan, OSV, cleanup
- [x] Inference routing: local-first (Ollama), NVIDIA opt-in per tenant, fail closed
- [x] `authorization/scope.yaml` (georgemridun.dev; attestation needs George's review)
### Checkpoint 3: build ✅ · 39 tests ✅ · eval 100% ✅ · self-test 15 findings ✅ · OSV live ✅ · Ollama live ✅ (slow)
### Not yet verified live (need credentials / DNS): surface+HIBP on georgemridun.dev, Graph, GitHub clone, real AI endpoints
- [ ] Publish TXT `_secrecon-challenge.georgemridun.dev`; set HIBP_API_KEY, AZURE_*, GITHUB_TOKEN; add tenant / repo / AI assets to scope.yaml
- [ ] Whole-task acceptance run over the real scope
- [ ] Deploy (Phase 4) — auth must be on before live credentials go on a public box

## Phase 3b: hardening (2026-12-14)
- [x] Next 16 / React 19 / zod 4 / Supabase clients; `npm audit` 0 vulnerabilities
- [x] Nonce CSP + security headers; middleware → proxy
- [x] Real D3FEND ingest (271) fed to the blue-team agent
- [x] Fixtures: loopback-only, self-identifying, refuse foreign ports; CLI starts fixtures
- [x] Supabase adapter: errors surfaced, asset_kind stored (migration 0003), scope stored before engagement, audit mirrored
- [x] Approvals: real approver, checked against scope approvers
- [x] Scope picker + real Scope page; estate scope restricted to its tenant
- [x] Rate limits, one engagement per tenant, /api/health
- [x] `npm run verify:rls` script (not yet run: no Supabase project)
### Checkpoint 3b: build ✅ · 46 tests ✅ · eval 100% ✅ · browser check dev + production CSP ✅

## Phase 5: P1 + P2 (2026-12-14)
- [x] P1-2 passive discovery · P1-3 AI red-team probes + CI gate · P1-4 Essential Eight / ISM report · P1-5 scheduler, drift, alerts
- [x] P2-9 KEV + EPSS · P2-7 AppSec wrappers · P2-6 CSPM / CIEM · P2-11 identity risk + reset proposals · P2-8 gated port scan · P2-10 remediation loop + ticketing
### Checkpoint 5: build ✅ · 108 tests ✅ · eval 100% ✅ · self-test 22 findings ✅ · rehearse/apply/rollback on fixture ✅ · scheduled run read-only ✅ · browser check ✅
### Not verified live: everything against real assets (P1-1), Semgrep/Trivy output parsing, AWS/Azure/GCP, NVD, crt.sh (unreachable from this machine), alerts delivery, Jira/Freshdesk, Entra reset, Supabase migration 0004
- [ ] Install semgrep + trivy (needs approval) and check the parsers against real output
- [ ] Apply migration 0004 with the others; run `npm run verify:rls`
- [x] promptfoo adapter: opt-in, local generation only (unverified against a real install)
- [ ] Install promptfoo (needs approval) and run it against the fixture agent

## Benchmark harness (2026-12-14)
- [x] `targets/appsec-fixture` (insecure OpenAPI + SAST/IaC bait) and `npm run benchmark`
- [x] Cross-assessor scoring: 7 families, 26/26, precision/recall 100% offline
- [x] Coverage matrix prints tool-gated (Semgrep/Trivy) and live-only checks with how to run them
- [ ] Live-only benchmark: real owned host (network), real domain (dns/discovery), throwaway cloud (CSPM/CIEM), real repo (full appsec)

## Gap-closure from analyst review (2026-12-14)
- [x] Independent validation harness: ZAP baseline + nmap + Prowler parsers, cross-check, `cli cross-check` (closes self-referential accuracy)
- [x] Remediation production kill-switch (SECRECON_REMEDIATION_APPLY)
- [x] Shared-store (Postgres) rate limiter with in-memory fallback
- [x] Findings CSV/JSON export API
- [x] Essential Eight operator-attested evidence intake (labelled, not a maturity claim)
- [x] Confirmed LLM chain guarding already in place
### Not closed by design: real weaponised web/network exploitation (no-weaponised-exploits rule); v2.7 adds only lab-only canary validation
### Needs operator input: real cross-check numbers, Supabase (RLS/auth/0004), VM deploy, scanner installs; roadmap: authenticated host scanning, SSO/RBAC

## Principal-review depth (2026-12-14)
- [x] Authenticated web scanning (per-asset auth via env, gated, read-only) + first surface tests
- [x] Entropy-based secret detection (Shannon pass alongside named rules)
- [x] Confirmed already built: Trivy IaC/image + Semgrep SAST; git-history secret scan; low-confidence banner CVEs
- [ ] (roadmap, needs operator) triage/SLA workflow state + UI; real-target accuracy numbers
- [x] Active-testing layer (opt-in, lab-only): gated web canaries, authz/IDOR, CVE validation, synthetic credentials, disposable PoCs, shannon-mock, tests + demo + docs
- [ ] (safety boundary, will not build) real exploit-framework execution / arbitrary weaponised payloads

## Roadmap build-out (2026-12-14)
- [x] Authenticated host/OS SSH audit (read-only, gated) + assessor wired + tests
- [x] Authenticated web crawl + access-control differential (read-only, conservative)
- [x] Entropy secret detection
- [x] CVE corroboration (reference-confirmed confidence upgrade)
- [x] Triage state + SLA (logic + memory/Supabase persistence + migration + /api/triage)
- [x] Confirmed already built: crt.sh/Shodan ASM discovery; webhook+email alerting
### Cannot do for sure: real weaponised exploitation/ZAP-active/real credential attacks/OSINT (safety); OpenVAS/Nessus + CSPM parity + SSO/RBAC + live accuracy + Supabase/VM (tool/infra/IdP); E8 four strategies (inherent)

## Launch-readiness pass (2026-12-15)
- [x] Single-box persistence (`SECRECON_STORE_FILE`), production refuses to serve with sign-in off, lab target restarts on demand for remediation
- [x] AI prose guard extended: hosts, IP addresses, ports, technique ids; CVEs in fix steps; backup model (`NVIDIA_FALLBACK_MODEL`), reported when used
- [x] README rewritten for outside readers; ACCEPTABLE_USE.md, SECURITY.md; screenshots and walkthrough video from a real lab run
- [x] Local git repository
### Checkpoint: 243 tests ✅ · build ✅ · benchmark 26/26 ✅ · eval 100% ✅ · API sweep 59/59 after restart ✅ · walkthrough 25/25 ✅ · accuracy audit 46/46 ✅
- [ ] Needs George: publish TXT `_secrecon-challenge.georgemridun.dev`, then the first real-domain run
- [ ] Needs George: Supabase project (migrations 0001 to 0006, `npm run verify:rls`), licence choice, hosting go-ahead, remote repository
