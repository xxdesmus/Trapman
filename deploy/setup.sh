#!/usr/bin/env bash
# Sets up Traphouse on a fresh Debian 12+ or Ubuntu 22.04+ server that has nothing
# else on it: nginx with a wildcard certificate in front, Traphouse behind it on
# loopback and without any way out. Run as root from the unpacked folder. It can
# be run again; answers, secret and log are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=/opt/traphouse ENV=/etc/traphouse.env CF=/etc/letsencrypt/cloudflare.ini
die() { echo "Stopped: $*" >&2; exit 1; }
# Three random letters for the tokens. shr and ctk mean something else in the maze.
letters() {
  local p=shr
  while [ "$p" = shr ] || [ "$p" = ctk ] || [ "${#p}" -ne 3 ]; do
    p=$(head -c 600 /dev/urandom | LC_ALL=C tr -dc a-z | cut -c1-3)
  done
  echo "$p"
}
[ "$(id -u)" = 0 ] || die "run this with sudo"
[ "$PWD" = "$APP" ] || die "the files belong in $APP"
command -v apt-get >/dev/null || die "this needs Debian or Ubuntu"

if [ ! -f "$ENV" ]; then
  read -rp "Domain of the trap, a whole spare one (example.com): " domain
  [[ $domain =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || die "'$domain' is not a domain name in lower case"
  read -rp "Invented company name for the website: " company
  [[ $company =~ ^[A-Za-z0-9][A-Za-z0-9\ .-]{1,58}$ ]] || die "use letters, digits, spaces, dots and hyphens"
  # Nobody has to know it, and nobody should: three random letters.
  prefix=$(letters)
  read -rp "Kind of company, freight, payments, games, hospital, shop or export: " profile
  [[ $profile == freight || $profile == payments || $profile == games || $profile == hospital || $profile == shop || $profile == export ]] || die "freight, payments, games, hospital, shop or export"
  read -rp "Is a separate landing page hosted at $domain itself? (yes/no): " landing
  case $landing in yes) portal=app ;; no) portal= ;; *) die "yes or no" ;; esac
  umask 077
  cat > "$ENV" <<EOF
TRAP_DOMAIN=$domain
TRAP_COMPANY="$company"
TRAP_TOKEN_PREFIX=$prefix
TRAP_PROFILE=$profile
TRAP_PORTAL=$portal
TRAP_SCHEME=https
TRAP_PUBLIC_PORT=443
TRAP_TRUST_PROXY=1
TRAP_ALLOW=127.0.0.1
TRAP_CAPTURE=1
TRAP_MAX_LOG_MB=2000
TRAP_MAX_CAPTURE_MB=8000
TRAP_EPOCH=$(date -u +%F)
EOF
  umask 022
fi
domain=$(sed -n 's/^TRAP_DOMAIN=//p' "$ENV")
[ -n "$domain" ] || die "$ENV has no TRAP_DOMAIN"

echo "== Swap"
if [ -z "$(swapon --show --noheadings)" ]; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap -q /swapfile && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "== Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq ca-certificates curl gnupg nginx certbot python3-certbot-dns-cloudflare unattended-upgrades
if ! command -v node >/dev/null || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 20 ]; then
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource.gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/nodesource.gpg
  echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -q && apt-get install -yq nodejs
fi
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades

echo "== Certificate for $domain and *.$domain"
if [ ! -d "/etc/letsencrypt/live/$domain" ]; then
  if [ ! -f "$CF" ]; then
    read -rsp "Cloudflare API token, limited to editing DNS of $domain (not shown): " token; echo
    [ -n "$token" ] || die "no token given"
    (umask 077; mkdir -p /etc/letsencrypt; printf 'dns_cloudflare_api_token = %s\n' "$token" > "$CF")
  fi
  echo "Let's Encrypt asks you to accept its terms: https://letsencrypt.org/repository/"
  # --agree-tos, or a run without a terminal (an ssh session from a deploy script)
  # dies on the yes/no question with an EOFError.
  certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$CF" --dns-cloudflare-propagation-seconds 30 \
    --register-unsafely-without-email --agree-tos --cert-name "$domain" -d "$domain" -d "*.$domain" --deploy-hook 'systemctl reload nginx' \
    || die "no certificate. If the token was wrong, correct it in $CF and run this again"
fi

echo "== Traphouse"
id traphouse >/dev/null 2>&1 || useradd --system --home-dir "$APP" --shell /usr/sbin/nologin traphouse
chown -R root:root "$APP" && chmod -R u=rwX,go=rX "$APP"
mkdir -p "$APP/data" && chown -R traphouse:traphouse "$APP/data" && chmod -R u=rwX,go= "$APP/data"
cat > /etc/systemd/system/traphouse.service <<EOF
[Unit]
Description=Traphouse
After=network.target

[Service]
User=traphouse
WorkingDirectory=$APP
EnvironmentFile=$ENV
ExecStart=$(command -v node) --max-old-space-size=448 src/main.js
Restart=always
RestartSec=3
MemoryMax=600M
# No swap, so a runaway heap is killed rather than the box swapping itself to a stop.
MemorySwapMax=0
CPUQuota=80%
TasksMax=64
UMask=0077
# No way out, enforced by the kernel: only loopback, where nginx and the tunnel are.
IPAddressDeny=any
IPAddressAllow=localhost
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=$APP/data
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
# Not MemoryDenyWriteExecute: node's JIT writes executable pages and would crash.

[Install]
WantedBy=multi-user.target
EOF

echo "== nginx"
# The edge header hands on what only the first server sees: the connection and
# what the client offered for TLS, which tells tools apart. A client cannot set it.
cat > /etc/nginx/sites-available/traphouse <<EOF
# The certificate comes by DNS, so port 80 has nothing to serve but the way to https.
server {
  listen 80 default_server;
  listen [::]:80 default_server;
  server_name $domain *.$domain;
  server_tokens off;
  access_log off;
  return 301 https://\$host\$request_uri;
}
server {
  listen 443 ssl http2 default_server;
  listen [::]:443 ssl http2 default_server;
  server_name $domain *.$domain;
  ssl_certificate /etc/letsencrypt/live/$domain/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/$domain/privkey.pem;
  server_tokens off;
  access_log off;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  gzip_vary on;
  gzip_proxied any;
  gzip_types text/plain text/css text/xml application/json application/javascript application/xml;
  client_max_body_size 1m;
  underscores_in_headers on;
  ignore_invalid_headers off;
  location / {
    proxy_pass http://127.0.0.1:8088;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
    proxy_set_header X-Trap-Edge "conn=\$connection nth=\$connection_requests port=\$remote_port http=\$server_protocol tls=\$ssl_protocol cipher=\$ssl_cipher offer=\$ssl_ciphers curves=\$ssl_curves";
  }
}
EOF
ln -sfn /etc/nginx/sites-available/traphouse /etc/nginx/sites-enabled/traphouse
[ ! -L /etc/nginx/sites-enabled/default ] || unlink /etc/nginx/sites-enabled/default
nginx -t
systemctl daemon-reload
systemctl enable -q traphouse nginx
systemctl restart traphouse nginx

echo "== Check"
# While it reads its log back after a restart, Traphouse answers 503 with Retry-After on
# purpose; on a large log that takes minutes. That answer means it runs, so it passes.
ok=
for _ in $(seq 60); do
  code=$(curl -sS -o /dev/null -D /tmp/traphouse-check.$$ -w '%{http_code}' --resolve "api.$domain:443:127.0.0.1" "https://api.$domain/v1/status" 2>/dev/null) || code=
  case $code in
    2??) ok=1 ;;
    503) grep -qi '^retry-after:' /tmp/traphouse-check.$$ && { ok=1; echo "Traphouse is up and still reading its log back; it answers once that is done."; } ;;
  esac
  [ -n "$ok" ] && break
  sleep 2
done
rm -f /tmp/traphouse-check.$$
[ -n "$ok" ] || { journalctl -u traphouse -n 20 --no-pager; die "Traphouse does not answer through nginx"; }
if runuser -u traphouse -- true && systemd-run --quiet --wait --pipe -p User=traphouse -p IPAddressDeny=any -p IPAddressAllow=localhost curl -s -m 5 -o /dev/null https://deb.nodesource.com; then
  die "outgoing traffic is not blocked on this kernel"
fi
free -m | sed -n 1,3p
echo
portal=$(sed -n 's/^TRAP_PORTAL=//p' "$ENV")
# The token below is a credential: whoever has it reads every capture. It is shown once
# and only its hash is kept; keep it out of shared terminals, logs and tickets.
if [ ! -f "$APP/data/dashboard-token" ]; then echo "SENSITIVE: the next line is the dashboard credential. Store it in a password manager; do not paste it into logs or chat."; node src/token.js; else echo "The dashboard token is kept. For a new one: cd $APP && sudo node src/token.js"; fi
echo "Dashboard: ssh -L 9091:127.0.0.1:9091 user@this-server, then http://localhost:9091"
echo "Ready: https://${portal:+$portal.}$domain (once DNS points here). Outgoing traffic of Traphouse is blocked."
