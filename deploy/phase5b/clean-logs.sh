#!/bin/sh
set -eu

days=${DDDA_LOG_RETENTION_DAYS:-14}
minimum=${DDDA_MIN_FREE_MIB:-256}
case "$days" in ''|0*|*[!0-9]*) echo 'Invalid DDDA_LOG_RETENTION_DAYS' >&2; exit 1 ;; esac
case "$minimum" in ''|0*|*[!0-9]*) echo 'Invalid DDDA_MIN_FREE_MIB' >&2; exit 1 ;; esac
test "${#days}" -le 5
test "${#minimum}" -le 7

cd /var/log/ddda5b
age=+$((days - 1))
for run in ./run.????????; do
 [ -d "$run" ] && [ ! -L "$run" ] || continue
 marker="$run/.active"
 [ -f "$marker" ] && [ ! -L "$marker" ] || continue
 (
  flock -n -x 9 || exit 0
  # Skip trees with unexpected files, symlinks, subdirectories or hard links.
  unexpected=$(find "$run" -mindepth 1 -maxdepth 1 \
   \( ! -type f -o -links +1 -o ! \( -name .active -o -name config.json \
   -o -name community.jsonl -o -name community.jsonl.previous \) \) -print -quit)
  [ -z "$unexpected" ] || exit 0
  recent=$(find "$run" -maxdepth 1 ! -mtime "$age" -print -quit)
  [ -z "$recent" ] || exit 0
  rm -f -- "$run/config.json" "$run/community.jsonl" "$run/community.jsonl.previous" "$marker"
  rmdir -- "$run"
 ) 9<"$marker"
done

status=0
for target in /var/log/ddda5b /var/lib/ddda5b; do
 disk=$(LC_ALL=C df -Pk -- "$target")
 free=$(printf '%s\n' "$disk" | awk 'NR == 2 {print $4}')
 case "$free" in ''|*[!0-9]*) echo "Cannot check free space for $target" >&2; exit 1 ;; esac
 if [ "$free" -lt "$((minimum * 1024))" ]; then
  echo "Low disk space at $target: ${free} KiB free, minimum ${minimum} MiB" >&2
  status=1
 fi
done
exit "$status"
