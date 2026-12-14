# SecRecon benchmark

Two ways to measure SecRecon, from safest to most realistic.

## 1. Offline, scored — `npm run benchmark`
Runs every assessor against the bundled deliberately-insecure fixtures in
`targets/` and prints precision/recall per family (currently 26/26, 100%/100%).
No credentials, no network, no real target. This is the regression gate.

Checks that cannot run offline are printed as **tool-gated** (install Semgrep /
Trivy to score `appsec.sast.*` / `appsec.iac.*`) or **live-only** (need a real
owned asset). The live-only rows are what section 2 covers.

## 2. Live, human-checked — the deliberately-vulnerable apps
`docker-compose.yml` stands up OWASP Juice Shop, VAmPI (a vulnerable API), and
optionally OWASP crAPI. Point SecRecon at them to exercise the live-only
assessors: surface + TLS, DNS/email, passive discovery, and the port scan.

**SecRecon will still refuse these unless you prove you own the host/domain.**
That gate is deliberate and is not bypassed here. Procedure:

1. **On a VM you own**, start the targets:
   ```
   ./benchmark/up.sh                 # Juice Shop :8081, VAmPI :8082
   ./benchmark/up.sh --profile crapi # also crAPI :8083
   ```
   Keep them off the public internet except for the window of the scan.
2. Point a DNS name at the VM, e.g. `bench.yourdomain.com`.
3. Prove ownership: `npm run cli -- verify yourdomain.com` and publish the TXT
   record it prints.
4. Copy `scope.benchmark-live.yaml`, replace every `<REPLACE…>`, and re-sign the
   attestation.
5. Run an engagement:
   ```
   npm run cli -- scan yourdomain.com
   ```
   or load the scope in the console and run it there.
6. Check the result against `EXPECTATIONS.md`.

### Why not just point it at a public test site?
Sites like `scanme.nmap.org` or `testphp.vulnweb.com` permit scanning, but you
can't publish a DNS TXT record on a domain you don't own, so SecRecon's
ownership gate refuses them. Running your own copy of a vulnerable app on your
own host is the clean, in-model way to benchmark the live checks.

### Cloud (CSPM/CIEM) and identity (Graph)
These need read-only credentials for an account you own. Point a throwaway
AWS/Azure/GCP account (e.g. via CloudGoat / TerraGoat) at the cloud assets in a
scope and set the read credentials in the environment. The offline benchmark
exercises the finding logic from `targets/cloud-fixture`; live credentials
exercise the collectors.
