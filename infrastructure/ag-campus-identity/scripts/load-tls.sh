#!/bin/sh
# Run on the Docker host after the appliance starts.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 CONTAINER PKI_DIRECTORY" >&2
    exit 2
fi

container=$1
pki=$2
for file in ca/ca.crt ldap/ldap.crt ldap/ldap.key; do
    [ -f "$pki/$file" ] && [ -r "$pki/$file" ] && [ -s "$pki/$file" ] || exit 1
done

tar -C "$pki" -cf - ca/ca.crt ldap/ldap.crt ldap/ldap.key |
    docker exec -i -u 0 "$container" sh -ec '
        umask 077
        runtime=/dev/shm/ag-identity
        test "$(stat -f -c %T /dev/shm)" = tmpfs
        test -d "$runtime"
        stage=$(mktemp -d "$runtime/upload.XXXXXXXX")
        trap '\''rm -rf -- "$stage"'\'' EXIT
        tar -xf - -C "$stage" -- ca/ca.crt ldap/ldap.crt ldap/ldap.key
        for file in ca/ca.crt ldap/ldap.crt ldap/ldap.key; do
            test -f "$stage/$file" && test ! -L "$stage/$file" && test -s "$stage/$file"
        done
        install -m 0600 "$stage/ca/ca.crt" "$stage/ca.crt"
        install -m 0600 "$stage/ldap/ldap.crt" "$stage/ldap.crt"
        install -m 0600 "$stage/ldap/ldap.key" "$stage/ldap.key"
        rm -r "$stage/ca" "$stage/ldap"
        flock "$runtime/upload.lock" sh -ec '\''
            test ! -e "$1/input" && test ! -e "$1/tls"
            mv -T "$2" "$1/input"
        '\'' lock "$runtime" "$stage"
    '
