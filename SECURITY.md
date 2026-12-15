# Security policy

## Reporting a vulnerability in SecRecon

Please report privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue.
Include what you found, how to reproduce it and the version (`package.json`).
Do not include real secrets or third-party data in a report.

## What to expect from the tool itself

- Secrets found during an assessment are redacted before storage and display.
- API keys are read server-side from the environment and never logged.
- The console sets a nonce-based Content-Security-Policy and standard security
  headers.
- A production server with sign-in off refuses to serve, unless the operator
  sets `SECRECON_ALLOW_NO_AUTH=1` for a loopback-only box.
- In multi-user mode, tenants are isolated by Postgres row-level security.
  Verify it with `npm run verify:rls` before the first sign-in.

## Known limits

- Accuracy on real targets has not been measured yet.
- Multi-user mode has not been verified against a live Supabase project yet.
- AI-written text is advisory; see the README for what is and is not checked.
