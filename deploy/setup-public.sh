#!/usr/bin/env bash
# First-time install of SecRecon as the PUBLIC DEMO on the VM that runs RepoRecon/SiteRecon.
# Run it as your normal user from the repo root on the VM:  ./deploy/setup-public.sh
# It is safe to re-run: it never overwrites an existing env file or Caddy block, and it
# validates the Caddyfile before reloading (restoring the previous one if validation fails).
set -euo pipefail
cd "$(dirname "$0")/.."
APP_DIR="$(pwd)"
APP_USER="$(id -un)"
ENV_FILE=/etc/secrecon/secrecon.env
CADDYFILE=/etc/caddy/Caddyfile
DOMAIN=secrecon.georgemridun.dev

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }

say "checks"
command -v node >/dev/null || die "node is not installed"
node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>20||(a===20&&b>=9)?0:1)' \
  || die "Node $(node -v) is too old; Next 16 needs Node 20.9 or newer"
command -v git >/dev/null || die "git is not installed (the repo assessor needs it)"
command -v caddy >/dev/null || die "caddy is not installed"
NPX="$(command -v npx)"
if ss -ltn | grep -q '127.0.0.1:3002 \|:3002 ' && ! systemctl is-active --quiet secrecon; then
  die "port 3002 is already used by something else; pick another port in deploy/secrecon.service and the Caddy block"
fi
IP_NOW="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | head -1 || true)"
[ -n "$IP_NOW" ] || echo "WARNING: $DOMAIN has no DNS A record yet. Caddy cannot get a certificate until it points at this VM."

say "install and build"
npm ci
npm run ingest
npm run ingest:intel || echo "KEV feed not refreshed; findings are ranked without it"
npm run build
test -f .next/BUILD_ID || die "build produced no .next/BUILD_ID"
mkdir -p data/store

say "environment file ($ENV_FILE)"
if sudo test -f "$ENV_FILE"; then
  echo "exists, left unchanged"
else
  SECRET="$(openssl rand -base64 48 | tr -d '\n')"
  printf 'NVIDIA API key for the lab self-test (leave empty for deterministic analysis): '
  read -rs NVKEY; echo
  sudo mkdir -p /etc/secrecon
  sudo tee "$ENV_FILE" >/dev/null <<EOF
NODE_ENV=production
PORT=3002
SECRECON_PUBLIC=1
SECRECON_PUBLIC_URL=https://$DOMAIN
SECRECON_STORE_FILE=$APP_DIR/data/store/store.json
SECRECON_VERIFY_SECRET=$SECRET
NVIDIA_API_KEY=$NVKEY
NVIDIA_MODEL=nvidia/nemotron-3-ultra-550b-a55b
NVIDIA_FALLBACK_MODEL=nvidia/nemotron-3.5-lightning-30b-a3b
SECRECON_NIM_LAB=1
EOF
  unset NVKEY SECRET
  sudo chown root:root "$ENV_FILE"; sudo chmod 600 "$ENV_FILE"
  echo "written (root-only, mode 600)"
fi

say "systemd service"
sed -e "s#^User=.*#User=$APP_USER#" \
    -e "s#^WorkingDirectory=.*#WorkingDirectory=$APP_DIR#" \
    -e "s#^ExecStart=/usr/bin/npx #ExecStart=$NPX #" \
    deploy/secrecon.service | sudo tee /etc/systemd/system/secrecon.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable secrecon >/dev/null
sudo systemctl restart secrecon
for i in $(seq 1 20); do curl -fsS http://127.0.0.1:3002/api/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:3002/api/health >/dev/null || die "health check failed: journalctl -u secrecon -n 50"
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3002/)"
[ "$code" = 200 ] || die "home page returned $code (expected 200 in public mode): check $ENV_FILE"
echo "app is up on 127.0.0.1:3002"

say "Caddy"
if sudo grep -q "^$DOMAIN" "$CADDYFILE"; then
  echo "a $DOMAIN block already exists in $CADDYFILE, left unchanged"
else
  sudo cp "$CADDYFILE" "$CADDYFILE.bak-secrecon"
  { echo; cat deploy/Caddyfile.public; } | sudo tee -a "$CADDYFILE" >/dev/null
  if ! sudo caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
    sudo cp "$CADDYFILE.bak-secrecon" "$CADDYFILE"
    die "Caddyfile did not validate; restored the previous one"
  fi
  sudo systemctl reload caddy
  echo "block added and Caddy reloaded (backup: $CADDYFILE.bak-secrecon)"
fi

say "done"
echo "Check: https://$DOMAIN  (first load may take a few seconds while Caddy gets the certificate)"
echo "Updates later: ./deploy/deploy.sh"
