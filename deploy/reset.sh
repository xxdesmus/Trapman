#!/usr/bin/env bash
# Gives the trap a new secret, and with it a new network: other hosts, people,
# records and tokens. For a test that starts from nothing. Run as root on a server
# that deploy/setup.sh has set up. Nothing is deleted: the old secret, log, captures
# and settings are moved to a folder of their own, and the script says how to go back.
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
domain=$(sed -n 's/^TRAP_DOMAIN=//p' "$ENV")
company=$(sed -n 's/^TRAP_COMPANY=//p' "$ENV" | tr -d '"')
[ -n "$domain" ] && [ -n "$company" ] && grep -q "^TRAP_TOKEN_PREFIX=" "$ENV" || die "$ENV has no domain, company or token prefix"
OLD=$APP-data-$(date +%F-%H%M%S)
[ ! -e "$OLD" ] || die "$OLD is there already"

cat <<TEXT
This gives $domain a new network.
- Visitors who are in the trap now lose their way: their hosts and tokens stop working.
- The dashboard starts at zero, without the earlier runs. Its token stays the same.
- The old data is kept in $OLD.
- The domain stays. Who knows it from before will know it again.

TEXT
read -rp "Company name [$company]: " new_company; new_company=${new_company:-$company}
[[ $new_company =~ ^[A-Za-z0-9][A-Za-z0-9\ .-]{1,58}$ ]] || die "use letters, digits, spaces, dots and hyphens"
new_prefix=$(letters)
read -rp "Type reset to go on: " sure
[ "$sure" = reset ] || die "nothing was changed"

answers() {
  for _ in $(seq 30); do
    # From loopback without a client address: not counted as a visitor.
    if curl -fs -o /dev/null -H "Host: api.$domain" http://127.0.0.1:8088/v1/status && curl -fs -o /dev/null http://127.0.0.1:9091/; then return 0; fi
    sleep 1
  done
  return 1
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
  fi
  systemctl start traphouse || true
  if answers; then die "the old network is running again, nothing is lost"; fi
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
answers || back
[ -s "$APP/data/secret" ] && ! cmp -s "$APP/data/secret" "$OLD/secret" || back
trap - ERR INT TERM

echo
echo "Ready: $new_company has a new network at $domain."
echo "The old one is in $OLD. To go back to it:"
echo "  sudo sh -ec 'systemctl stop traphouse; mv $APP/data $OLD-new; cp -p $OLD/traphouse.env $ENV; mv $OLD $APP/data; systemctl start traphouse'"
