# Contributing to SecRecon

Thanks for helping. SecRecon is a defence-only tool, so a few rules come before
code style.

## Ground rules

These are part of the design. A pull request that removes or weakens any of
them will not be merged, whatever the reason given:

- Nothing runs outside a scope manifest with a current owner attestation.
- Public domains must pass the DNS ownership check before any scan.
- Action tiers are deterministic; `forbidden` actions are never generated.
- No weaponised exploits, and no scanning of systems the operator does not own.
- No per-person OSINT. Evidence about people is reduced to counts.
- The audit log is append-only and secrets are redacted before storage.
- Inference is local-first; a hosted model is opt-in per tenant and fails closed.
- Scheduled runs never approve or apply anything.

## Getting started

```bash
npm install
npm run dev        # console at http://localhost:3000, with the bundled lab target
npm test           # unit and route tests
npx tsc --noEmit   # type check
npm run benchmark  # planted-weakness benchmark
```

Never put real keys in the repo. Copy `.env.example` to `.env.local` (git ignores
it). To assess your own assets, copy `authorization/scope.template.yaml` to
`authorization/scope.yaml` (also ignored).

## Pull requests

- Keep each change focused, with tests for new behaviour and a failing test
  first for bug fixes.
- `npm test` and `npx tsc --noEmit` must pass.
- Say what you verified and how. Do not claim accuracy figures you did not measure.
- New checks must be read-only, cite the evidence they rely on, and map only to
  framework IDs that exist in `data/frameworks/`.

## Reporting a vulnerability

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
