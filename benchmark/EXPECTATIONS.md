# Live benchmark — what each target should produce

Live apps drift between versions, so this is a human-checkable checklist, not an
automated score (the offline `npm run benchmark` is the scored one). After an
engagement over `scope.benchmark-live.yaml`, confirm the findings below appear.

## Juice Shop / VAmPI host (surface assessor)
- [ ] `web.security_headers.missing` — no CSP / X-Content-Type-Options / etc.
- [ ] `web.tech_disclosure` — framework/version banners (X-Powered-By, Server)
- [ ] `web.cookie.insecure` — session cookie without Secure/HttpOnly/SameSite
- [ ] `web.http_not_redirected` — only if served over plain HTTP with no HTTPS redirect
- [ ] `web.no_tls` / `web.tls.cert_expiring` — only when you put HTTPS in front

## Your real domain (email + credential exposure)
- [ ] One or more of `dns.spf.*`, `dns.dmarc.*`, `dns.dkim.not_found` — depends on your DNS
- [ ] `identity.credential_exposure` — only if HIBP_API_KEY is set AND the domain has breached accounts

## Passive discovery (never scans what it finds)
- [ ] `discovery.new_asset` candidate(s) — subdomains from crt.sh/DNS, listed, not contacted

## Port scan (tier-1, owned host only)
- [ ] `network.exposed_service` for the app ports (8081/8082) and anything else open
- [ ] `network.service_cve` — only when a service announces a version with a known CVE

## Your repo (if listed)
- [ ] `repo.hardcoded_secrets` / `repo.secrets_in_history` — if any secrets are present
- [ ] `repo.vulnerable_dependency` — from OSV over your lockfile
- [ ] `appsec.sast.*` (Semgrep), `appsec.iac.*` / `appsec.container.cve` (Trivy) — if those tools are installed
- [ ] `appsec.api.*` — if the repo contains an OpenAPI/Swagger spec

## Derived (always, from the above)
- [ ] Essential Eight / ISM report reflects the gaps found
- [ ] KEV/EPSS enrichment ranks any finding carrying a CVE
- [ ] Identity-risk score moves if identity findings appear
