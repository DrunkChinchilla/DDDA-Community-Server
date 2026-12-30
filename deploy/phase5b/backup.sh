#!/bin/sh
set -eu
umask 077
test "$(id -un)" = ddda5a
test "$(systemctl show -p ActiveState --value ddda-community)" = inactive
cd /var/backups/ddda5b
dir=$(mktemp -d copy.XXXXXXXX)
cd "$dir"
file="$PWD/world.community.db"
/opt/ddda5b/gateway storage backup --source /var/lib/ddda5b/world.community.db --destination "$file"
/opt/ddda5b/gateway storage verify --source "$file"
sha256sum world.community.db > SHA256SUMS
printf '%s\n' "$file"
