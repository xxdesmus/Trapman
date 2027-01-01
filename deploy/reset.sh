#!/usr/bin/env bash
# Gives the trap a new secret, and with it a new network: other hosts, people,
# records and tokens. For a test that starts from nothing. Run as root on a server
# that deploy/setup.sh has set up. Nothing is deleted: the old secret, log, captures
# and settings are moved to a folder of their own, kept for root alone, and the script
# says how to go back. deploy/archives.sh lists every such folder.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=/opt/traphouse ENV=/etc/traphouse.env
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
[ "$PWD" = "$APP" ] || die "this is for the server, with the files in $APP"
[ -f "$ENV" ] && [ -f "$APP/data/secret" ] || die "nothing to reset, run deploy/setup.sh first"
! grep -qE '^TRAP_(SECRET|DATA_DIR)=.' "$ENV" || die "$ENV sets TRAP_SECRET or TRAP_DATA_DIR, so the secret is not in $APP/data"
# The check below asks from loopback and must reach the maze itself, as the operator.
grep -q '^TRAP_OPERATOR_IPS=' "$ENV" || die "$ENV has no TRAP_OPERATOR_IPS; run deploy/setup.sh again first"
domain=$(sed -n 's/^TRAP_DOMAIN=//p' "$ENV")
company=$(sed -n 's/^TRAP_COMPANY=//p' "$ENV" | tr -d '"')
[ -n "$domain" ] && [ -n "$company" ] && grep -q "^TRAP_TOKEN_PREFIX=" "$ENV" || die "$ENV has no domain, company or token prefix"
OLD=$APP-data-$(date +%F-%H%M%S)
[ ! -e "$OLD" ] || die "$OLD is there already"
umask 077
work=$(mktemp -d)

cat <<TEXT
This gives $domain a new network.
- Visitors who are in the trap now lose their way: their hosts and tokens stop working.
- The dashboard starts at zero, without the earlier runs. Its token stays the same.
- The old data is kept in $OLD, for root alone. Nothing deletes it.
- Run the event collector first, or the part of the log it has not read yet stays in $OLD.
- The domain stays. Who knows it from before will know it again.

Copies of earlier data already on this server:
TEXT
bash deploy/archives.sh | sed 's/^/  /'
echo
read -rp "Company name [$company]: " new_company; new_company=${new_company:-$company}
[[ $new_company =~ ^[A-Za-z0-9][A-Za-z0-9\ .-]{1,58}$ ]] || die "use letters, digits, spaces, dots and hyphens"
new_prefix=$(letters)
read -rp "Type reset to go on: " sure
[ "$sure" = reset ] || die "nothing was changed"

# Waits for a real answer of the maze (200 with JSON) and of the dashboard. While
# Traphouse reads a long log back it answers 503 with Retry-After: that is waited for
# as long as $1 seconds allows; anything else gets 60.
answers() {
  local limit=${1:-60} start=$SECONDS code replay=
  while :; do
    # From loopback without a client address: the operator, not counted as a visitor.
    code=$(curl -s -m 10 -o "$work/body" -D "$work/head" -w '%{http_code}' -H "Host: api.$domain" http://127.0.0.1:8088/v1/status) || code=000
    if [ "$code" = 200 ] && [ "$(head -c 1 "$work/body")" = '{' ] && curl -fs -m 10 -o /dev/null http://127.0.0.1:9091/; then return 0; fi
    if [ "$code" = 503 ] && grep -qi '^retry-after:' "$work/head"; then replay=1; fi
    if [ $((SECONDS - start)) -ge "$([ -n "$replay" ] && echo "$limit" || echo 60)" ]; then return 1; fi
    sleep 1
  done
}
# Whatever goes wrong from here on, the old network comes back.
back() {
  trap - ERR INT TERM
  echo "That failed. Putting the old data back." >&2
  systemctl stop traphouse || true
  if [ -d "$OLD" ]; then
    [ ! -e "$APP/data" ] || mv "$APP/data" "$OLD-failed"
    [ ! -f "$OLD/traphouse.env" ] || cp -p "$OLD/traphouse.env" "$ENV"
    mv "$OLD" "$APP/data"
    chown -R traphouse:traphouse "$APP/data"
    [ ! -d "$OLD-failed" ] || { chown -R root:root "$OLD-failed"; chmod -R go= "$OLD-failed"; }
  fi
  systemctl start traphouse || true
  # The old log can be long to read back.
  if answers 900; then die "the old network is running again, nothing is lost"; fi
  journalctl -u traphouse -n 20 --no-pager || true
  die "Traphouse does not answer. The old data is in $APP/data"
}
trap back ERR INT TERM

systemctl stop traphouse
mv "$APP/data" "$OLD"
cp -p "$ENV" "$OLD/traphouse.env"
install -d -o traphouse -g traphouse -m 700 "$APP/data"
for f in ip2asn-combined.tsv.gz dashboard-token; do [ ! -f "$OLD/$f" ] || cp -p "$OLD/$f" "$APP/data/"; done
# The newest date in the maze is today, as on a new server.
sed -i -e "s/^TRAP_COMPANY=.*/TRAP_COMPANY=\"$new_company\"/" -e "s/^TRAP_TOKEN_PREFIX=.*/TRAP_TOKEN_PREFIX=$new_prefix/" -e "s/^TRAP_EPOCH=.*/TRAP_EPOCH=$(date -u +%F)/" "$ENV"
systemctl start traphouse
answers 60 || back
[ -s "$APP/data/secret" ] && ! cmp -s "$APP/data/secret" "$OLD/secret" || back
trap - ERR INT TERM
rm -rf "$work"
# The old data is evidence now: root's alone, and out of reach of the service user.
chown -R root:root "$OLD" && chmod -R go= "$OLD"

echo
echo "Ready: $new_company has a new network at $domain."
echo "The old one is in $OLD. To go back to it:"
echo "  sudo sh -ec 'systemctl stop traphouse; mv $APP/data $OLD-new; chown -R root:root $OLD-new; chmod -R go= $OLD-new; cp -p $OLD/traphouse.env $ENV; mv $OLD $APP/data; chown -R traphouse:traphouse $APP/data; systemctl start traphouse'"
echo "deploy/archives.sh lists the kept copies; nothing deletes them for you."
