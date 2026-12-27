#!/bin/bash
set -euo pipefail
umask 077

if [[ $# != 2 ]]; then
    echo "Usage: $0 PKI_DIRECTORY PHASE5B_DIRECTORY_LDIF" >&2
    exit 2
fi
pki=$1
backup=$2
image=ag-campus-identity:0.5.0-phase5c
scripts=$(dirname "$0")/../scripts
work=$(mktemp -d)
suffix=${work##*.}
fresh=ag-phase5c-fresh-$suffix
migrated=ag-phase5c-migrated-$suffix
invalid=ag-phase5c-invalid-$suffix
network=ag-phase5c-net-$suffix
volume=ag-phase5c-data-$suffix
base=dc=ag,dc=test

cleanup() {
    result=$?
    if [[ $result != 0 ]]; then
        docker logs "$fresh" >&2 2>/dev/null || :
        docker logs "$migrated" >&2 2>/dev/null || :
    fi
    docker rm -fv "$fresh" "$migrated" "$invalid" >/dev/null 2>&1 || :
    docker volume rm "$volume" >/dev/null 2>&1 || :
    docker network rm "$network" >/dev/null 2>&1 || :
    rm -rf "$work"
}
trap cleanup EXIT

admin_search() {
    docker exec "$1" ldapsearch -LLL -Q -Y EXTERNAL -H ldapi:/// "${@:2}"
}

load_and_wait() {
    for attempt in {1..15}; do
        if docker exec "$1" test -d /dev/shm/ag-identity; then break; fi
        sleep 1
    done
    if docker exec "$1" ss -H -ltn 'sport = :389 or sport = :636' | grep -q .; then
        echo 'LDAP TCP port opened before runtime provisioning' >&2
        return 1
    fi
    "$scripts/load-tls.sh" "$1" "$pki"
    for attempt in {1..25}; do
        listener=$(docker exec "$1" ss -H -ltn 'sport = :636') || return 1
        if [[ -n "$listener" ]]; then return; fi
        sleep 1
    done
    return 1
}

docker network create --internal "$network" >/dev/null
docker run -d --name "$fresh" --network "$network" --network-alias ldap.ag.test \
    --add-host ldap.ag.test:127.0.0.1 "$image" >/dev/null
load_and_wait "$fresh"

docker run --rm -i --network "$network" "$image" sh -ec '
    cat > /dev/shm/ca.crt
    openssl s_client -brief -connect ldap.ag.test:636 -servername ldap.ag.test \
        -CAfile /dev/shm/ca.crt -verify_hostname ldap.ag.test -verify_return_error < /dev/null
' < "$pki/ca/ca.crt"
echo 'PASS separate isolated network client'

docker exec -i "$fresh" bash -se <<'CONTAINER'
set -euo pipefail
umask 077
base=dc=ag,dc=test
url=ldaps://ldap.ag.test:636
tls=/dev/shm/ag-identity/tls
export LDAPTLS_CACERT="$tls/ca.crt" LDAPTLS_REQCERT=demand LDAPTLS_REQSAN=demand

expect_code() {
    local expected=$1 actual=0
    shift
    "$@" >/dev/null 2>&1 || actual=$?
    [[ "$actual" == "$expected" ]] || {
        printf 'Expected result %s, got %s from %s\n' "$expected" "$actual" "$1" >&2
        return 1
    }
}

expect_hidden() {
    local result=0
    "$@" >/dev/null 2>&1 || result=$?
    [[ "$result" == 32 || "$result" == 50 ]]
}

handshake() {
    openssl s_client -brief -connect ldap.ag.test:636 -servername ldap.ag.test \
        -CAfile "$tls/ca.crt" -verify_return_error "$@" </dev/null >/dev/null 2>&1
}

handshake -verify_hostname ldap.ag.test -tls1_2
handshake -verify_hostname ldap.ag.test -tls1_3
! handshake -verify_hostname incorrect.ag.test -tls1_3 || exit 1
! handshake -verify_hostname ldap.ag.test -tls1 -cipher 'DEFAULT:@SECLEVEL=0' || exit 1
! handshake -verify_hostname ldap.ag.test -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' || exit 1
[[ -z "$(ss -H -ltn 'sport = :389')" ]]
[[ "$(stat -c '%a:%U:%G' "$tls/ldap.key")" == 640:root:openldap ]]
[[ "$(stat -f -c %T "$tls")" == tmpfs ]]
echo 'PASS TLS 1.2/1.3, legacy protocol and hostname rejection, closed 389, tmpfs key permissions'

admin=( -LLL -Q -Y EXTERNAL -H ldapi:/// )
local_auth=( -Q -Y EXTERNAL -H ldapi:/// )
[[ "$(ldapsearch "${admin[@]}" -b "$base" '(objectClass=*)' dn | grep -c '^dn:')" == 18 ]]
[[ "$(ldapsearch "${admin[@]}" -b "ou=Groups,$base" '(objectClass=posixGroup)' dn | grep -c '^dn:')" == 11 ]]
[[ "$(ldapsearch "${admin[@]}" -b "ou=People,$base" '(objectClass=posixAccount)' dn | grep -c '^dn:')" == 3 ]]
ldapwhoami "${local_auth[@]}" | grep -Fq 'uidNumber=0'
echo 'PASS LDAPI root and 18 directory entries'

secret_dir=$(mktemp -d /dev/shm/phase5c-passwords.XXXXXXXX)
trap 'rm -rf "$secret_dir"' EXIT
for person in amorgan jellis creed; do
    dn="uid=$person,ou=People,$base"
    openssl rand -hex 32 > "$secret_dir/$person"
    ldappasswd "${local_auth[@]}" -T "$secret_dir/$person" "$dn"
    ldapwhoami -x -H "$url" -D "$dn" -y "$secret_dir/$person" | grep -Fq "dn:$dn"
    ldapsearch "${admin[@]}" -o ldif-wrap=no -s base -b "$dn" '(objectClass=*)' userPassword |
        awk '/^userPassword:: / {print $2}' | base64 -d |
        grep -Fq '{ARGON2}$argon2i$v=19$m=65536,t=3,p=1$'
done
self="uid=amorgan,ou=People,$base"
peer="uid=jellis,ou=People,$base"
group="cn=security,ou=Groups,$base"
auth=( -x -H "$url" -D "$self" -y "$secret_dir/amorgan" )
ldapsearch "${auth[@]}" -LLL -s base -b "$self" '(objectClass=*)' uid userPassword > "$secret_dir/self.ldif"
grep -Fxq 'uid: amorgan' "$secret_dir/self.ldif"
! grep -q '^userPassword:' "$secret_dir/self.ldif" || exit 1
expect_code 49 ldapwhoami -x -H "$url" -D "$self" -y "$secret_dir/jellis"
expect_code 13 ldapwhoami -x -H ldapi:/// -D "$self" -y "$secret_dir/amorgan"
expect_hidden ldapsearch -x -H "$url" -s base -b "$self" '(objectClass=*)' dn
expect_hidden ldapsearch "${auth[@]}" -s base -b "$peer" '(objectClass=*)' dn
expect_hidden ldapsearch "${auth[@]}" -s base -b "$group" '(objectClass=*)' memberUid
expect_code 50 ldapmodify "${auth[@]}" <<LDIF
dn: $self
changetype: modify
replace: displayName
displayName: Unauthorized change
LDIF
ldapsearch "${admin[@]}" -s base -b "$group" '(objectClass=*)' memberUid | grep -Fxq 'memberUid: amorgan'
echo 'PASS employee binds, Argon2i parameters, invalid credentials, local simple bind, anonymous read, self read, hash visibility, peer/group read, user modification and administrator group visibility'
CONTAINER

admin_search "$fresh" -b "$base" '(objectClass=*)' entryUUID > "$work/fresh.ldif"
credential_state=$(admin_search "$fresh" -o ldif-wrap=no -b "ou=People,$base" \
    '(objectClass=posixAccount)' userPassword | sha256sum)
docker restart -t 10 "$fresh" >/dev/null
load_and_wait "$fresh"
admin_search "$fresh" -b "$base" '(objectClass=*)' entryUUID | cmp "$work/fresh.ldif" -
[[ "$(admin_search "$fresh" -o ldif-wrap=no -b "ou=People,$base" \
    '(objectClass=posixAccount)' userPassword | sha256sum)" == "$credential_state" ]]
echo 'PASS restart retained all 18 UUIDs and all three password attributes'

docker volume create "$volume" >/dev/null
docker run --rm -i --network none -v "$volume:/var/lib/ldap" "$image" sh -ec '
    umask 077
    install -d -m 0755 -o openldap -g openldap /run/slapd
    slapadd -f /etc/ag-identity/slapd-bootstrap.conf
    chown openldap:openldap /var/lib/ldap/data.mdb /var/lib/ldap/lock.mdb
    echo ag-campus-identity-v0.5.0 > /var/lib/ldap/.initialized
' < "$backup"
docker run -d --name "$migrated" --network none -v "$volume:/var/lib/ldap" \
    "$image" /usr/local/sbin/start-ldap --require-existing >/dev/null
load_and_wait "$migrated"
admin_search "$migrated" -b "$base" '(objectClass=*)' entryUUID > "$work/migrated.ldif"
[[ "$(grep -c '^dn:' "$work/migrated.ldif")" == 18 ]]
awk '/^dn:/ {dn=$0} /^entryUUID:/ {print dn, $0}' "$backup" | sort > "$work/baseline"
awk '/^dn:/ {dn=$0} /^entryUUID:/ {print dn, $0}' "$work/migrated.ldif" | sort > "$work/all"
[[ "$(wc -l < "$work/baseline")" == 4 ]]
[[ -z "$(comm -23 "$work/baseline" "$work/all")" ]]
echo 'PASS migration retained all four Phase 5B DN/UUID pairs'

docker stop -t 10 "$migrated" >/dev/null
docker rm "$migrated" >/dev/null
docker run -d --name "$migrated" --network none -v "$volume:/var/lib/ldap" \
    ag-campus-identity:0.5.0-phase5b-rollback >/dev/null
for attempt in {1..15}; do
    if admin_search "$migrated" -b "$base" '(objectClass=*)' entryUUID > "$work/rollback.ldif" 2>/dev/null; then
        break
    fi
    sleep 1
done
cmp "$work/migrated.ldif" "$work/rollback.ldif"
[[ -z "$(docker exec "$migrated" ss -H -ltn 'sport = :389 or sport = :636')" ]]
echo 'PASS image-only rollback retained the migrated database and returned to LDAPI-only'

mkdir -p "$work/invalid/ca" "$work/invalid/ldap"
cp "$pki/ca/ca.crt" "$work/invalid/ca/"
cp "$pki/ldap/ldap.crt" "$work/invalid/ldap/"
cp "$pki/ldap/ldap.crt" "$work/invalid/ldap/ldap.key"
docker run -d --name "$invalid" --network none "$image" >/dev/null
for attempt in {1..15}; do
    if docker exec "$invalid" test -d /dev/shm/ag-identity; then break; fi
    sleep 1
done
"$scripts/load-tls.sh" "$invalid" "$work/invalid"
[[ "$(timeout 20 docker wait "$invalid")" == 1 ]]
invalid_volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/ldap"}}{{.Name}}{{end}}{{end}}' "$invalid")
docker run --rm --network none -v "$invalid_volume:/var/lib/ldap:ro" "$image" \
    sh -ec 'test ! -e /var/lib/ldap/data.mdb && test ! -e /var/lib/ldap/.initialized'
echo 'PASS invalid runtime key failed closed before database initialization'
