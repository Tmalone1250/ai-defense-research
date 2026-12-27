FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="Alchemy Guild Linux Authentication Client"
LABEL org.opencontainers.image.version="0.5.0-phase5d"

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates iproute2 libnss-ldapd libpam-ldapd login nslcd openssl util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i -E 's/^(passwd|group):.*/\1: files ldap/; s/^shadow:.*/shadow: files/' /etc/nsswitch.conf \
    && ln -sf /dev/shm/ag-linux-client/nslcd.conf /etc/nslcd.conf

COPY configs/nslcd.conf /usr/local/share/ag-linux-client/nslcd.conf
COPY configs/login.pam /etc/pam.d/login
COPY scripts/start-client /usr/local/sbin/start-client
RUN chmod 0755 /usr/local/sbin/start-client

VOLUME ["/home"]
CMD ["/usr/local/sbin/start-client"]
