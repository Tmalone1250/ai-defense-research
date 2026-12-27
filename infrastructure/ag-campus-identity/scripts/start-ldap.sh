#!/bin/sh
set -eu
umask 077

CONFIG=/etc/ag-identity/slapd-tls.conf
LDIF_DIR=/etc/ag-identity/ldif
DB_DIR=/var/lib/ldap
STATE_FILE="$DB_DIR/.initialized"
RUNTIME=/dev/shm/ag-identity
SOCKET=ldapi:///
SLAPD_PID=
EVIDENCE_PID=
REQUIRE_EXISTING=0

fail() {
    echo "[identity] ERROR: $*" >&2
    exit 1
}

cleanup() {
    if [ -n "$SLAPD_PID" ]; then
        kill "$SLAPD_PID" 2>/dev/null || :
        wait "$SLAPD_PID" 2>/dev/null || :
    fi
    if [ -n "$EVIDENCE_PID" ]; then
        wait "$EVIDENCE_PID" 2>/dev/null || :
        rm -f "$RUNTIME/evidence.fifo"
    fi
}

start_slapd() {
    filter=/usr/local/share/ag-identity/ldap-events.awk
    if [ "$1" = "$SOCKET ldaps:///" ] && [ -f "$filter" ]; then
        # Never write slapd's unfiltered operation stream to Docker logs.
        mkfifo "$RUNTIME/evidence.fifo"
        generation=$(cat /proc/sys/kernel/random/uuid)
        TZ=UTC awk -v generation="$generation" -f "$filter" \
            < "$RUNTIME/evidence.fifo" > "$RUNTIME/ldap-events.tsv" &
        EVIDENCE_PID=$!
        slapd -f "$CONFIG" -h "$1" -u openldap -g openldap -d 256 \
            > "$RUNTIME/evidence.fifo" 2>&1 &
    else
        slapd -f "$CONFIG" -h "$1" -u openldap -g openldap -d 0 &
    fi
    SLAPD_PID=$!
}

if [ "${1:-}" = "--require-existing" ]; then
    REQUIRE_EXISTING=1
    shift
fi
[ "$#" -eq 0 ] || fail "Unknown startup argument"
[ "$(id -u)" -eq 0 ] || fail "Startup requires container root"
[ "$(stat -f -c %T /dev/shm)" = tmpfs ] || fail "/dev/shm must be tmpfs"

trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# The host publishes the complete bundle atomically. Give the operator time to
# inject it after Docker or GNS3 starts the container.
install -d -m 0700 -o root -g root "$RUNTIME"
echo "[identity] Waiting for the runtime TLS bundle"
remaining=120
until [ -d "$RUNTIME/input" ]; do
    [ "$remaining" -gt 0 ] || fail "TLS bundle was not supplied"
    sleep 1
    remaining=$((remaining - 1))
done

install -d -m 0750 -o root -g openldap "$RUNTIME" "$RUNTIME/tls"
install -m 0640 -o root -g openldap "$RUNTIME/input/ca.crt" "$RUNTIME/tls/ca.crt"
install -m 0640 -o root -g openldap "$RUNTIME/input/ldap.crt" "$RUNTIME/tls/ldap.crt"
install -m 0640 -o root -g openldap "$RUNTIME/input/ldap.key" "$RUNTIME/tls/ldap.key"
rm -f "$RUNTIME/input/ca.crt" "$RUNTIME/input/ldap.crt" "$RUNTIME/input/ldap.key"
rmdir "$RUNTIME/input"

openssl verify -purpose sslserver -verify_hostname ldap.ag.test \
    -CAfile "$RUNTIME/tls/ca.crt" "$RUNTIME/tls/ldap.crt"
openssl x509 -in "$RUNTIME/tls/ldap.crt" -pubkey -noout > "$RUNTIME/cert.pub"
openssl pkey -in "$RUNTIME/tls/ldap.key" -passin pass: -pubout > "$RUNTIME/key.pub"
cmp -s "$RUNTIME/cert.pub" "$RUNTIME/key.pub" || fail "TLS certificate and private key differ"
rm -f "$RUNTIME/cert.pub" "$RUNTIME/key.pub"

install -d -m 0755 -o openldap -g openldap /run/slapd
slaptest -u -f "$CONFIG"

install -d -m 0700 -o openldap -g openldap "$DB_DIR"
exec 9>"$DB_DIR/.startup-lock"
flock -n 9 || fail "Directory is already in use"

if [ -f "$STATE_FILE" ]; then
    state=$(cat "$STATE_FILE")
else
    state=new
fi
if [ "$REQUIRE_EXISTING" -eq 1 ]; then
    case "$state" in
        ag-campus-identity-v0.5.0|ag-campus-identity-v0.5.0-phase5c) ;;
        *) fail "Expected a previously initialized directory" ;;
    esac
fi

case "$state" in
    new)
        [ ! -e "$DB_DIR/data.mdb" ] && [ ! -e "$DB_DIR/lock.mdb" ] \
            || fail "Unrecognized existing database"
        printf '%s\n' ag-campus-identity-v0.5.0-phase5c-initializing > "$STATE_FILE.next"
        mv "$STATE_FILE.next" "$STATE_FILE"
        seed_base=1
        ;;
    ag-campus-identity-v0.5.0-phase5c-initializing)
        seed_base=1
        ;;
    ag-campus-identity-v0.5.0|ag-campus-identity-v0.5.0-phase5c)
        [ -s "$DB_DIR/data.mdb" ] || fail "Initialized database is missing"
        seed_base=0
        ;;
    *) fail "Unknown directory initialization marker" ;;
esac

if [ "$state" != ag-campus-identity-v0.5.0-phase5c ]; then
    echo "[identity] Provisioning directory over LDAPI"
    start_slapd "$SOCKET"
    remaining=20
    until ldapwhoami -Q -Y EXTERNAL -H "$SOCKET" >/dev/null 2>&1; do
        kill -0 "$SLAPD_PID" 2>/dev/null || fail "Local provisioning listener exited"
        [ "$remaining" -gt 0 ] || fail "Local provisioning listener did not start"
        sleep 1
        remaining=$((remaining - 1))
    done

    # Add each LDIF record individually so a retry can skip LDAP result 68
    # (already exists) while treating every other failure as fatal.
    seed=$(mktemp -d "$RUNTIME/seed.XXXXXXXX")
    if [ "$seed_base" -eq 1 ]; then
        set -- "$LDIF_DIR/01-base.ldif"
    else
        ldapsearch -LLL -Q -Y EXTERNAL -H "$SOCKET" -s base \
            -b dc=ag,dc=test '(objectClass=dcObject)' dn | grep -Fxq 'dn: dc=ag,dc=test' \
            || fail "Existing directory does not contain the expected base"
        set --
    fi
    for ldif in "$@" "$LDIF_DIR/02-groups.ldif" "$LDIF_DIR/03-users.ldif"; do
        awk -v dir="$seed" 'BEGIN { RS=""; ORS="\n" } { print > (dir "/" sprintf("%03d.ldif", NR)); }' "$ldif"
        for record in "$seed/"*.ldif; do
            result=0
            ldapadd -Q -Y EXTERNAL -H "$SOCKET" -f "$record" >/dev/null || result=$?
            [ "$result" -eq 0 ] || [ "$result" -eq 68 ] || fail "Directory provisioning failed"
            rm "$record"
        done
    done
    rmdir "$seed"
    kill "$SLAPD_PID"
    wait "$SLAPD_PID"
    SLAPD_PID=
    printf '%s\n' ag-campus-identity-v0.5.0-phase5c > "$STATE_FILE.next"
    mv "$STATE_FILE.next" "$STATE_FILE"
fi

echo "[identity] Starting LDAPI and LDAPS on TCP 636"
start_slapd "$SOCKET ldaps:///"
wait "$SLAPD_PID"
SLAPD_PID=
