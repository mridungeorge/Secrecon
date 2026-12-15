# Deploying SecRecon on the GCP VM

## Choose a mode

- **Public demo (for the LinkedIn link): anyone can use it, no account.** Each
  browser gets its own private workspace; visitors never see each other's
  results or your estate; fixes are never applied and tickets never sent; runs
  are rate-limited; visitor data is deleted after 7 days without use. A visitor
  can scan a real domain only after proving ownership with a DNS record.
  Follow "Public demo setup" below.
- **Private (recommended for now): just you, no Supabase.** Caddy asks for a
  password; the app listens on loopback only; data is saved to a file on the VM.
  Follow "Private single-user setup" below.
- **Community: other people sign in with their own accounts.** Needs a Supabase
  project, migrations and `npm run verify:rls`. See "Supabase" at the end.

## Public demo setup

Quick path: point a DNS A record for `secrecon.georgemridun.dev` at the VM, clone
the repo on the VM, then run `./deploy/setup-public.sh` from the repo root. It
builds, writes the env file below (asking for the NVIDIA key, generating the
verify secret), installs the service, appends `deploy/Caddyfile.public` and
validates Caddy before reloading. Re-running it changes nothing that exists.

Or by hand:

`/etc/secrecon/secrecon.env` (root-owned, mode 600):

```bash
NODE_ENV=production
PORT=3002
SECRECON_PUBLIC=1
SECRECON_STORE_FILE=/home/george_mridunus1/secrecon/data/store/store.json
SECRECON_VERIFY_SECRET=            # 32+ random characters: openssl rand -base64 48
# Limits (these are the defaults):
# SECRECON_PUBLIC_RUNS_PER_IP=3          runs per address per hour
# SECRECON_PUBLIC_RUNS_PER_DAY=100       runs per day, all visitors together
# SECRECON_PUBLIC_CONCURRENT_RUNS=3      runs at the same time
# SECRECON_PUBLIC_DOMAIN_CHECKS_PER_IP=20
# SECRECON_PUBLIC_RETENTION_DAYS=7
# AI on the bundled self-test only. A visitor's own domain is analysed
# without sending anything to NVIDIA.
# NVIDIA_API_KEY=
# NVIDIA_MODEL=nvidia/nemotron-3-ultra-550b-a55b
# NVIDIA_FALLBACK_MODEL=nvidia/nemotron-3.5-lightning-30b-a3b
# SECRECON_NIM_LAB=1
```

Do not set `SECRECON_SCOPE_FILE` or put your estate scope on this box: run your
own estate locally. Use `deploy/Caddyfile.public` (no password, indexing allowed). Each run costs about ten
NVIDIA calls; the limits above cap that at 100 runs a day.

## Private single-user setup

Put these in `/etc/secrecon/secrecon.env` (root-owned, mode 600):

```bash
NODE_ENV=production
PORT=3002
# No Supabase: sign-in is off, so the app refuses to serve unless you confirm
# it sits behind Caddy's password and listens on loopback only.
SECRECON_ALLOW_NO_AUTH=1
# Keep engagements, decisions and verified domains across restarts.
SECRECON_STORE_FILE=/home/george_mridunus1/secrecon/data/store/store.json
# The name approvals are recorded under; must be in the scope's approvers.
SECRECON_APPROVER=George
# Copy this from your local .env.local. The DNS ownership record is derived
# from it, so a different secret means a different TXT value to publish.
SECRECON_VERIFY_SECRET=
# AI analysis (optional). Without these the analysis is deterministic.
# NVIDIA_API_KEY=
# NVIDIA_MODEL=nvidia/nemotron-3-ultra-550b-a55b
# NVIDIA_FALLBACK_MODEL=nvidia/nemotron-3.5-lightning-30b-a3b
# SECRECON_NIM_TENANTS=dev     # and set `inference: nvidia` in the scope
```

Then install the service and add `deploy/Caddyfile.snippet` with a password
hash from `caddy hash-password`. Check from outside that
`https://secrecon.georgemridun.dev` asks for the password, and that
`http://<vm-ip>:3002` does not answer.


Mirrors the RepoRecon / SiteRecon setup: Caddy fronts a systemd-managed Next
server, with a `deploy.sh` wrapper and a fine-grained GitHub token for pulls.

## First-time setup

```bash
# 1. clone (read-only HTTPS token already on the VM)
cd ~ && git clone https://github.com/mridungeorge/secrecon.git
cd secrecon && npm ci && npm run build

# 2. env file (root-owned, not world-readable — holds the service-role key)
sudo mkdir -p /etc/secrecon
sudo cp .env.example /etc/secrecon/secrecon.env
sudo nano /etc/secrecon/secrecon.env     # fill in Supabase URL + keys (required: sign-in must be on before the console is published)
sudo chmod 600 /etc/secrecon/secrecon.env

# 3. systemd service
sudo cp deploy/secrecon.service /etc/systemd/system/secrecon.service
sudo systemctl daemon-reload
sudo systemctl enable --now secrecon
systemctl status secrecon --no-pager

# 4. Caddy
#   append deploy/Caddyfile.snippet to the VM Caddyfile, then:
sudo systemctl reload caddy
```

With Supabase configured, apply `supabase/migrations/0001` to `0006` in order and run
`npm run verify:rls` before the first sign-in; it must end with "All RLS checks
passed". Set `SECRECON_ESTATE_TENANT` to your tenant uuid so only you can run
`authorization/scope.yaml`, and list your sign-in email under its `approvers`.

Check: `curl -s http://127.0.0.1:3002/api/health` and then
`https://secrecon.georgemridun.dev`.

## Updates

```bash
cd ~/secrecon && ./deploy/deploy.sh
```

Pulls, `npm ci`, builds, refuses to restart on a missing `.next/BUILD_ID`,
restarts the service, and health-checks `/api/state`.

## Supabase (for community / multi-tenant mode)

1. Create a Supabase project.
2. Apply the schema + RLS, every migration in order (0001 to 0006): `for f in supabase/migrations/*.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done`.
3. Put the project URL, anon key and service-role key into
   `/etc/secrecon/secrecon.env` (both `NEXT_PUBLIC_SUPABASE_*` and the
   server-only `SUPABASE_*`), then `./deploy/deploy.sh`.
4. In Supabase Auth settings, add `https://secrecon.georgemridun.dev` as a
   redirect URL. For password sign-in without email confirmation, turn off
   "Confirm email" (or wire the magic-link callback).

With the Supabase vars blank, a production server refuses to serve (HTTP 503 on
everything but `/api/health`), because sign-in would be off. Do not publish the
console through Caddy in that state. For a loopback-only smoke test, set
`SECRECON_ALLOW_NO_AUTH=1` and, to keep data across restarts,
`SECRECON_STORE_FILE=data/store/store.json`.

> **Do not expose dev mode publicly once live sources are configured.** With
> auth off, anyone who can reach the site can start engagements and read the
> findings for your tenant, repos and domains. Before `HIBP_API_KEY`,
> `AZURE_*` or `GITHUB_TOKEN` go into `/etc/secrecon/secrecon.env`, either turn
> on Supabase auth or keep Caddy restricted (IP allow-list / basic auth).

## Live sources and inference on the box

- Secrets live only in `/etc/secrecon/secrecon.env` (root, `chmod 600`); see
  `.env.example` for every variable. Set `SECRECON_VERIFY_SECRET` (32+ chars).
- `npm run ingest` on the box so ATT&CK / ATLAS IDs are current.
- Inference is local-first: install Ollama on the VM and set `OLLAMA_MODEL`,
  or opt your own tenant in to NVIDIA with `SECRECON_NIM_TENANTS`.
- `git` must be installed (repo assessor).
