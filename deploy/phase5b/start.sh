#!/bin/sh
set -eu
umask 077
install_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
gateway="$install_dir/gateway"
template="$install_dir/community.json.in"
if [ ! -f "$template" ] || [ ! -r "$template" ] || [ ! -s "$template" ] || [ -L "$template" ]; then
 echo "Expected a readable, nonempty template at $template" >&2
 exit 1
fi
cd /etc/ddda5a
case "${DDDA_BIND_IP:-}" in
 ''|*[!0-9.]*) echo 'Expected a single IPv4 address' >&2; exit 1 ;;
esac
case "$DDDA_BIND_IP" in
 127.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*) ;;
 *) echo 'Private or loopback bind required' >&2; exit 1 ;;
esac
ip -4 -o addr show | awk -v want="$DDDA_BIND_IP" '{split($4,a,"/"); if(a[1]==want) ok=1} END{exit !ok}'
listen="$DDDA_BIND_IP:14443"
case "$DDDA_TLS_NAME" in ''|*.invalid|*[!A-Za-z0-9.-]*) exit 1 ;; esac
for pair in gateway native; do
 openssl x509 -in "$pair.crt" -noout -checkend 0
 pub=$(openssl x509 -in "$pair.crt" -pubkey -noout)
 key=$(openssl pkey -in "$pair.key" -passin pass: -pubout)
 test -n "$pub" && test "$key" = "$pub" || exit 1
done
test "$(openssl x509 -in gateway.crt -noout -pubkey)" != "$key"
openssl x509 -in gateway.crt -noout -checkhost "$DDDA_TLS_NAME" | grep -F 'does match certificate' >/dev/null
cd /var/lib/ddda5a/pair01
for f in participants.json access-keys.json; do
 test -s "$f" && test ! -L "$f" || exit 1
done
"$gateway" participants list --file participants.json >/dev/null
"$gateway" keys list --file access-keys.json >/dev/null
case ${1:-run} in
 check) exit 0 ;;
 run) ;;
 *) exit 2 ;;
esac
cd /var/log/ddda5b
run=$(mktemp -d run.XXXXXXXX)
exec 9>"$run/.active"
flock -n -x 9
sed -e "s/@RUN@/$run/g" -e "s/@LISTEN@/$listen/g" "$template" > "$run/config.json"
exec "$gateway" gateway --config "$PWD/$run/config.json" --allowRemoteGateway
