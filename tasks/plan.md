# Implementation Plan: SecRecon v2 — AI agents (NVIDIA) + verified one-box scan

## Overview
Turn SecRecon's labelled-but-deterministic "agents" into real LLM agents backed by
the NVIDIA API (OpenAI-compatible NIM endpoint), add a "type your domain → prove
ownership → full scan" flow, and wire the remaining live sources. Every existing
safety rule stays: scope + attestation gate, deterministic tiers, no exploits,
no scan-any-URL, no per-person OSINT, append-only audit, redaction.

## Architecture decisions
- **LLM is an advisor, never a gate.** Agents read findings and write analysis.
  Tiers, scope checks and approvals stay in plain TypeScript. Agent output that
  names an unknown finding ID, an out-of-scope asset, an unvalidated framework ID
  or a tier is dropped, not trusted.
- **NVIDIA via plain `fetch`** to `https://integrate.api.nvidia.com/v1/chat/completions`
  (no new dependency). Model from `NVIDIA_MODEL` (default `nvidia/nemotron-3-ultra-550b-a55b`),
  key from `NVIDIA_API_KEY` (server-side only). Timeouts, token caps, one retry.
- **Graceful offline mode.** No key → agents fall back to deterministic text, so
  build, eval and tests still run with zero setup (as today).
- **Untrusted context.** Findings evidence can carry attacker text (e.g. the
  prompt-injection fixture). It goes to the model as delimited data; agents have
  no tools; output is schema-validated (zod) and rendered via React escaping.
- **Data minimisation to the vendor.** Credential-exposure findings go to the
  model as counts only — no account names, masked or not.
- **Agent roster:** `planner` (which assessors per asset, chosen only from the
  registry), `red-team analyst` (attack-chain correlation across finding IDs),
  `blue-team` (remediation steps + D3FEND, as tier-2 *proposals*), `soc` (report
  narrative + priorities). One shared engine for CLI and app.
- **Ownership verification** via DNS TXT `_secrecon.<domain>` = HMAC(tenant, domain).
  Verified domain + typed attestation → generated scope manifest, loaded through
  the same validator as YAML (refactor `loadScope` into parse + file read).
- **Tests:** `node:test` via `tsx --test` (no new dependency).

## Task list (see tasks/todo.md)
Phase 1 — Agent layer (NVIDIA)  ·  Phase 2 — Verified domain scan  ·
Phase 3 — Live sources (repo clone, Graph)  ·  Phase 4 — Platform (Supabase, auth, deploy, Next upgrade)

## Risks
| Risk | Impact | Mitigation |
|---|---|---|
| Prompt injection via evidence steers the agents | Med | No tools; schema-validated output; IDs cross-checked; tiers in code |
| Model ID unavailable on NVIDIA catalog | Low | Env-configurable; verify with `/v1/models` once key is present |
| Sending findings to a third-party LLM | Med | Redacted evidence; cred-exposure as counts; documented in README |
| DNS TXT spoofing / stale verification | Med | HMAC token bound to tenant; re-verify on each scan; expiry |
| Next 14 critical advisory | High (public) | Upgrade before deploy (Phase 4) |

## Open questions
- NVIDIA model preference (default Llama 3.3 70B Instruct).
- Supabase project + GCP VM access for Phase 4.
