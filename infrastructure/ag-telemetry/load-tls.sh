#!/bin/sh
# Load lab PKI TLS materials into SRV-TELEMETRY-1 persistent volume.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 CONTAINER PKI_DIRECTORY" >&2
    exit 2
fi

container=$1
pki=$2
for file in ca/ca.crt telemetry/telemetry.crt telemetry/telemetry.key; do
    [ -f "$pki/$file" ] && [ -r "$pki/$file" ] && [ -s "$pki/$file" ] || exit 1
done

tar -C "$pki" -cf - ca/ca.crt telemetry/telemetry.crt telemetry/telemetry.key |
    docker exec -i -u 0 "$container" sh -ec '
        umask 077
        dest=/var/lib/ag-telemetry/tls
        mkdir -p "$dest"
        chmod 0700 "$dest"
        stage=$(mktemp -d /var/lib/ag-telemetry/.tls.XXXXXXXX)
        trap '\''rm -rf -- "$stage"'\'' EXIT
        tar -xf - -C "$stage" -- ca/ca.crt telemetry/telemetry.crt telemetry/telemetry.key
        install -m 0600 "$stage/ca/ca.crt" "$dest/ca.crt"
        install -m 0600 "$stage/telemetry/telemetry.crt" "$dest/telemetry.crt"
        install -m 0600 "$stage/telemetry/telemetry.key" "$dest/telemetry.key"
    '
