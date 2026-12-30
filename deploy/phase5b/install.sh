#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
test "$(id -u)" = 0
test "$(uname -m)" = x86_64
. /etc/os-release
test "$ID:$VERSION_ID" = ubuntu:24.04
sha256sum --strict -c SHA256SUMS
id ddda5a >/dev/null
test -s /etc/ddda5a/azure.env
for p in /opt/ddda5b /var/lib/ddda5b /var/log/ddda5b /var/backups/ddda5b /etc/systemd/system/ddda-community.service /etc/systemd/system/ddda-community-log-cleanup.service /etc/systemd/system/ddda-community-log-cleanup.timer; do
 if [ -e "$p" ] || [ -L "$p" ]; then echo "Refusing existing $p" >&2; exit 1; fi
done
install -d -m 0755 /opt/ddda5b
install -m 0755 gateway start.sh backup.sh timeline.py clean-logs.sh /opt/ddda5b/
install -m 0644 community.json.in /opt/ddda5b/
install -d -m 0700 -o ddda5a -g ddda5a /var/lib/ddda5b /var/log/ddda5b /var/backups/ddda5b
install -m 0644 ddda-community.service ddda-community-log-cleanup.service ddda-community-log-cleanup.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/ddda-community.service /etc/systemd/system/ddda-community-log-cleanup.timer
systemctl daemon-reload
echo 'Installed inactive. Check the registry and key metadata before starting.'
