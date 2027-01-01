#!/usr/bin/env bash
# Sets up Traphouse on a fresh Debian 12+ or Ubuntu 22.04+ server that has nothing
# else on it: nginx with a wildcard certificate in front, Traphouse behind it on
# loopback and without any way out. Run as root from the unpacked folder. It can
# be run again; answers, secret, log and certificate credentials are kept.
#
# deploy/setup.sh --render DIR [DOMAIN] only writes the systemd unit and the two nginx
# site variants into DIR, changing nothing else, so CI can check them.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=/opt/traphouse ENV=/etc/traphouse.env CF=/etc/letsencrypt/cloudflare.ini
SITE=/etc/nginx/sites-available/traphouse
EDGE=/var/log/traphouse-edge EDGE_FORMAT=/etc/nginx/conf.d/traphouse-edge-log.conf
# Node's active LTS line. An older node is replaced by this one.
NODE_MAJOR=24
die() { echo "Stopped: $*" >&2; exit 1; }
# Three random letters for the tokens. shr and ctk mean something else in the maze.
letters() {
  local p=shr
  while [ "$p" = shr ] || [ "$p" = ctk ] || [ "${#p}" -ne 3 ]; do
    p=$(head -c 600 /dev/urandom | LC_ALL=C tr -dc a-z | cut -c1-3)
  done
  echo "$p"
}
# Writes stdin to $1 with mode $2 in one step: the file is made 0600 beside the target
# and renamed over it, so nobody ever sees it half written or with looser rights.
put() { local tmp; tmp=$(mktemp "$1.XXXXXX"); cat > "$tmp" && chmod "$2" "$tmp" && mv -f "$tmp" "$1" || { rm -f "$tmp"; return 1; }; }

unit() {
  cat <<EOF
[Unit]
Description=Traphouse
After=network.target

[Service]
User=traphouse
WorkingDirectory=$APP
EnvironmentFile=$ENV
ExecStart=$1 --max-old-space-size=448 src/main.js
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
}

# The edge header hands on what only the first server sees: the connection and
# what the client offered for TLS, which tells tools apart. A client cannot set it.
# $2 is the access_log line: off, or the independent edge log once harden.sh has
# defined its format, so a later run of this script does not switch that log off.
site() {
  cat <<EOF
# The certificate comes by DNS, so port 80 has nothing to serve but the way to https.
server {
  listen 80 default_server;
  listen [::]:80 default_server;
  server_name $1 *.$1;
  server_tokens off;
  $2
  return 301 https://\$host\$request_uri;
}
server {
  listen 443 ssl http2 default_server;
  listen [::]:443 ssl http2 default_server;
  server_name $1 *.$1;
  ssl_certificate /etc/letsencrypt/live/$1/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/$1/privkey.pem;
  server_tokens off;
  $2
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
}
EDGE_LINE="access_log $EDGE/access.log traphouse_edge;"

if [ "${1:-}" = --render ]; then
  out=${2:?usage: $0 --render DIR [DOMAIN]} domain=${3:-example.com}
  mkdir -p "$out"
  unit "$(command -v node || echo /usr/bin/node)" > "$out/traphouse.service"
  site "$domain" 'access_log off;' > "$out/site.conf"
  site "$domain" "$EDGE_LINE" > "$out/site-edge.conf"
  exit 0
fi

[ "$(id -u)" = 0 ] || die "run this with sudo"
[ "$PWD" = "$APP" ] || die "the files belong in $APP"
command -v apt-get >/dev/null || die "this needs Debian or Ubuntu"
umask 022
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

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
  # Extra request details are personal data even after redaction.
  read -rp "Keep a full capture of every request (personal data; you decide how long to keep it)? (yes/no) [no]: " full
  case ${full:-no} in yes) capture=1 ;; no) capture=0 ;; *) die "yes or no" ;; esac
  # Loopback is the operator: setup, reset and the verifier ask from there. Their requests
  # are answered by the maze itself and logged as the operator's, not as a visitor's.
  put "$ENV" 0600 <<EOF
TRAP_DOMAIN=$domain
TRAP_COMPANY="$company"
TRAP_TOKEN_PREFIX=$prefix
TRAP_PROFILE=$profile
TRAP_PORTAL=$portal
TRAP_SCHEME=https
TRAP_PUBLIC_PORT=443
TRAP_TRUST_PROXY=1
TRAP_OPERATOR_IPS=127.0.0.1,::1
TRAP_CAPTURE=$capture
TRAP_MAX_LOG_MB=2000
TRAP_MAX_CAPTURE_MB=8000
TRAP_EPOCH=$(date -u +%F)
EOF
fi
chown root:root "$ENV" && chmod 0600 "$ENV"
# Earlier versions wrote TRAP_ALLOW=127.0.0.1, which answers loopback with a bare "ok"
# that never reaches the maze, so the check below proved nothing. Loopback becomes the
# operator instead. Only that exact line is replaced; anything set by hand stays.
awk '$0 == "TRAP_ALLOW=127.0.0.1" { next } /^TRAP_OPERATOR_IPS=/ { seen = 1 } { print }
  END { if (!seen) print "TRAP_OPERATOR_IPS=127.0.0.1,::1" }' "$ENV" > "$work/env"
if ! cmp -s "$work/env" "$ENV"; then
  put "$ENV" 0600 < "$work/env"
  echo "$ENV: loopback is now the operator (TRAP_OPERATOR_IPS), not TRAP_ALLOW"
fi
domain=$(sed -n 's/^TRAP_DOMAIN=//p' "$ENV")
[[ $domain =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || die "$ENV has no valid TRAP_DOMAIN"
if grep -qx 'TRAP_CAPTURE=1' "$ENV"; then
  echo "Note: TRAP_CAPTURE=1 stores personal data in $APP/data/capture. Review retention before continuing."
fi

echo "== Swap"
if [ -z "$(swapon --show --noheadings)" ]; then
  (umask 077; fallocate -l 1G /swapfile) && chmod 600 /swapfile && mkswap -q /swapfile && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "== Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq ca-certificates curl gnupg nginx certbot python3-certbot-dns-cloudflare unattended-upgrades
if ! command -v node >/dev/null || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt "$NODE_MAJOR" ]; then
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource.gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/nodesource.gpg
  echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_$NODE_MAJOR.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -q && apt-get install -yq nodejs
fi
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge "$NODE_MAJOR" ] || die "node $NODE_MAJOR or newer did not install"
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades

echo "== Certificate for $domain and *.$domain"
# The credentials are only asked for when there is none; a later run keeps them, and
# certbot's timer needs them for every renewal.
[ ! -f "$CF" ] || { chown root:root "$CF"; chmod 0600 "$CF"; }
if [ ! -d "/etc/letsencrypt/live/$domain" ]; then
  if [ ! -f "$CF" ]; then
    read -rsp "Cloudflare API token, limited to editing DNS of $domain (not shown): " token; echo
    [ -n "$token" ] || die "no token given"
    mkdir -p /etc/letsencrypt
    printf 'dns_cloudflare_api_token = %s\n' "$token" | put "$CF" 0600
    unset token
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
# The code belongs to root and may be read by all; the data folder is left out of that,
# even for a moment: it holds the secret, the log and the captures, and the running
# service keeps writing there during a second run.
find "$APP" -path "$APP/data" -prune -o ! -type l -exec chown root:root {} + -exec chmod u=rwX,go=rX {} +
(umask 077; mkdir -p "$APP/data")
chown -R traphouse:traphouse "$APP/data" && chmod -R u=rwX,go= "$APP/data"
# A wrong setting in the env file stops here, before the running service is restarted.
# Parse the unit's environment as data, never as a shell program.
runuser -u traphouse -- node --input-type=module -e \
  'import { loadConfig } from "./src/config.js"; import { parseEnv } from "node:util"; import { readFileSync } from "node:fs"; loadConfig(parseEnv(readFileSync(0,"utf8")))' < "$ENV" \
  || die "$ENV holds a setting Traphouse refuses (see above); the running service was left alone"
unit "$(command -v node)" | put /etc/systemd/system/traphouse.service 0644

echo "== nginx"
# With harden.sh's log format in place the site keeps the edge log; without it, off.
if [ -f "$EDGE_FORMAT" ] && grep -q 'log_format traphouse_edge ' "$EDGE_FORMAT"; then
  install -d -o root -g adm -m 0750 "$EDGE"
  log=$EDGE_LINE
else
  log='access_log off;'
fi
[ ! -f "$SITE" ] || cp -p "$SITE" "$work/site.before"
site "$domain" "$log" | put "$SITE" 0644
ln -sfn "$SITE" /etc/nginx/sites-enabled/traphouse
[ ! -L /etc/nginx/sites-enabled/default ] || unlink /etc/nginx/sites-enabled/default
if ! nginx -t; then
  if [ -f "$work/site.before" ]; then put "$SITE" 0644 < "$work/site.before"; else rm -f "$SITE" /etc/nginx/sites-enabled/traphouse; fi
  die "nginx refused the new site; the previous one was put back"
fi
[ "$log" = 'access_log off;' ] || echo "edge log kept: $EDGE/access.log"
systemctl daemon-reload
systemctl enable -q traphouse nginx
systemctl restart traphouse nginx

echo "== Check"
# Only a real answer of the maze counts: /v1/status with JSON, asked from loopback, which
# is the operator and not counted as a visitor. While Traphouse reads its log back after
# a restart it answers 503 with Retry-After on purpose; on a large log that takes minutes,
# so that is waited for (TRAP_READY_SECONDS), but it is not ready yet.
wait_for=${TRAP_READY_SECONDS:-900}
start=$SECONDS replay=
while :; do
  code=$(curl -sS -m 10 -o "$work/body" -D "$work/head" -w '%{http_code}' --resolve "api.$domain:443:127.0.0.1" "https://api.$domain/v1/status" 2>/dev/null) || code=000
  case $code in
    2??)
      [ "$(head -c 1 "$work/body")" = '{' ] || die "api.$domain/v1/status answered $code without JSON: something other than the maze answers loopback (TRAP_ALLOW in $ENV?)"
      echo "Traphouse answers through nginx."
      break ;;
    503)
      if grep -qi '^retry-after:' "$work/head" && [ -z "$replay" ]; then
        replay=1; echo "Traphouse runs and is reading its log back; waiting until it serves (up to ${wait_for}s)."
      fi ;;
  esac
  systemctl is-failed -q traphouse && { journalctl -u traphouse -n 20 --no-pager; die "the Traphouse service failed"; }
  elapsed=$((SECONDS - start))
  if [ "$elapsed" -ge "$wait_for" ] || { [ -z "$replay" ] && [ "$elapsed" -ge 120 ]; }; then
    journalctl -u traphouse -n 20 --no-pager
    if [ -n "$replay" ]; then die "Traphouse is still reading its log back after ${elapsed}s; it is not ready yet. Run this again later, or raise TRAP_READY_SECONDS"; fi
    die "Traphouse does not answer through nginx (last answer: $code)"
  fi
  sleep 2
done
# Compare a working control to the same uid in the live service's cgroup. A
# broken network, proxy or transient test unit cannot prove service isolation.
probe=(setpriv --reuid=traphouse --regid=traphouse --init-groups curl -q --noproxy '*' -s -m 5 -o /dev/null http://1.1.1.1/)
"${probe[@]}" || die "outbound control failed outside the service; isolation unverified"
cg=$(systemctl show -p ControlGroup --value traphouse)
[[ $cg == /*/traphouse.service && -w /sys/fs/cgroup$cg/cgroup.procs ]] || die "cannot verify the service cgroup"
rc=0
( echo "$BASHPID" > "/sys/fs/cgroup$cg/cgroup.procs" && exec "${probe[@]}" ) || rc=$?
case $rc in
  7|28) echo "Outbound probe blocked inside traphouse.service." ;;
  0) systemctl stop traphouse; die "outgoing traffic is not blocked; stopped traphouse" ;;
  *) die "outbound probe failed unexpectedly (exit $rc); isolation unverified" ;;
esac
free -m | sed -n 1,3p
echo
portal=$(sed -n 's/^TRAP_PORTAL=//p' "$ENV")
# The token below is a credential: whoever has it reads every capture. It is shown once
# and only its hash is kept; keep it out of shared terminals, logs and tickets. It is made
# by the service's own user, never by root running the app's code.
if [ ! -f "$APP/data/dashboard-token" ]; then echo "SENSITIVE: the next line is the dashboard credential. Store it in a password manager; do not paste it into logs or chat."; runuser -u traphouse -- node src/token.js; else echo "The dashboard token is kept. For a new one: cd $APP && sudo -u traphouse node src/token.js"; fi
echo "Dashboard: ssh -L 9091:127.0.0.1:9091 user@this-server, then http://localhost:9091"
echo "Ready: https://${portal:+$portal.}$domain (once DNS points here). Outgoing traffic of Traphouse is blocked."
