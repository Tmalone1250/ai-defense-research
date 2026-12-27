#!/bin/sh

set -eu
umask 077

CONFIG="/etc/ag-identity/slapd-bootstrap.conf"
BASE_LDIF="/etc/ag-identity/ldif/01-base.ldif"
DB_DIR="/var/lib/ldap"
STATE_FILE="$DB_DIR/.initialized"

echo "[identity] Preparing LDAP directories"

install -d -m 0700 -o openldap -g openldap "$DB_DIR"
install -d -m 0755 -o openldap -g openldap /run/slapd

echo "[identity] Validating configuration"

slaptest -u -f "$CONFIG"

if [ ! -f "$STATE_FILE" ]; then
    if [ -e "$DB_DIR/data.mdb" ] || [ -e "$DB_DIR/lock.mdb" ]; then
        echo "[identity] ERROR: Unrecognized existing database."
        exit 1
    fi

    echo "[identity] Initializing directory database"

    slapadd -f "$CONFIG" -l "$BASE_LDIF"

    chown -R openldap:openldap "$DB_DIR"

    printf '%s\n' "ag-campus-identity-v0.5.0" > "$STATE_FILE"

    echo "[identity] Initialization complete"
else
    if [ ! -s "$DB_DIR/data.mdb" ]; then
        echo "[identity] ERROR: Initialized database is missing."
        exit 1
    fi

    echo "[identity] Existing database detected"
fi

echo "[identity] Starting OpenLDAP in local-only mode"

exec slapd \
    -f "$CONFIG" \
    -h "ldapi:///" \
    -u openldap \
    -g openldap \
    -d 0
