#!/usr/bin/env bash
# Lists every copy of Traphouse data kept outside the active data folder: the folders
# deploy/reset.sh leaves (/opt/traphouse-data-*) and the backups of a migration
# (/root/traphouse-migrate.*). They hold what the active caps do not cover: visitor
# addresses, the event log and, with TRAP_CAPTURE=1, whole requests.
#
# Nothing here deletes anything. Decide how long you keep such a copy; this only says
# which ones are older than that (TRAP_ARCHIVE_DAYS, 90 by default) or readable by other
# users. To let one go: copy it off the box, encrypted, check the copy, then remove it
# by hand.
#   deploy/archives.sh           list them
#   deploy/archives.sh --lock    also make each one root's alone (root:root, no rights for
#                                others); nothing is moved or deleted
set -euo pipefail
days=${TRAP_ARCHIVE_DAYS:-90}
[[ $days =~ ^[0-9]+$ ]] || { echo "TRAP_ARCHIVE_DAYS is not a number of days" >&2; exit 1; }
lock=0
case ${1:-} in --lock) lock=1 ;; '') ;; *) echo "usage: $0 [--lock]" >&2; exit 2 ;; esac
[ "$lock" = 0 ] || [ "$(id -u)" = 0 ] || { echo "--lock needs root" >&2; exit 1; }
shopt -s nullglob
now=$(date +%s) n=0 due=0 open=0
# ARCHIVE_ROOT only moves the search into a test folder.
R=${ARCHIVE_ROOT:-}
for d in "$R"/opt/traphouse-data-* "$R"/opt/trapman-data-* "$R"/root/traphouse-migrate.*; do
  [ -d "$d" ] && [ ! -L "$d" ] || continue
  n=$((n + 1))
  age=$(( (now - $(stat -c %Y "$d")) / 86400 ))
  size=$(du -sh "$d" 2>/dev/null | cut -f1)
  note=
  if [ "$age" -ge "$days" ]; then note+=" over ${days} days: review"; due=$((due + 1)); fi
  if [ -n "$(find "$d" \( -perm -o=r -o -perm -g=r \) ! -type l -print -quit 2>/dev/null)" ] || [ "$(stat -c %U "$d")" != root ]; then
    if [ "$lock" = 1 ]; then
      chown -R -h root:root "$d" && chmod -R go= "$d" && note+=" locked"
    else
      note+=" readable beyond root (--lock)"; open=$((open + 1))
    fi
  fi
  printf '%-44s %6s %4sd %s%s\n' "$d" "$size" "$age" "$(stat -c '%a %U:%G' "$d")" "$note"
done
[ "$n" -gt 0 ] || { echo "No archived Traphouse data."; exit 0; }
echo "$n archive(s); $due over ${days} days; $open readable beyond root. Nothing was deleted."
