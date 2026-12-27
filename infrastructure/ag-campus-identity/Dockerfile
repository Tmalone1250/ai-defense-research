
FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="Alchemy Guild Identity Infrastructure"
LABEL org.opencontainers.image.version="0.5.0-phase5c"
LABEL org.opencontainers.image.description="OpenLDAP appliance for defensive AI research"

RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        --no-install-recommends debconf; \
    printf 'slapd slapd/no_configuration boolean true\n' \
        | debconf-set-selections; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        --no-install-recommends \
        slapd \
        ldap-utils \
        ca-certificates \
        openssl \
        util-linux \
        iproute2 \
        iputils-ping \
        dnsutils; \
    rm -rf /var/lib/apt/lists/*

COPY configs/slapd-bootstrap.conf /etc/ag-identity/slapd-bootstrap.conf
COPY configs/slapd-tls.conf /etc/ag-identity/slapd-tls.conf
COPY ldif/01-base.ldif /etc/ag-identity/ldif/01-base.ldif
COPY ldif/02-groups.ldif /etc/ag-identity/ldif/02-groups.ldif
COPY ldif/03-users.ldif /etc/ag-identity/ldif/03-users.ldif
COPY scripts/start-ldap.sh /usr/local/sbin/start-ldap

RUN chmod 0755 /usr/local/sbin/start-ldap \
    && test "$(head -n 1 /usr/local/sbin/start-ldap)" = "#!/bin/sh" \
    && sh -n /usr/local/sbin/start-ldap

VOLUME ["/var/lib/ldap"]

CMD ["/usr/local/sbin/start-ldap"]
