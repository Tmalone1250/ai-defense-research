FROM ag-campus-identity:0.5.0-phase5d
LABEL org.opencontainers.image.version="0.5.0-phase5e-evidence"
COPY scripts/start-ldap.sh /usr/local/sbin/start-ldap
COPY phase5e/ldap-events.awk /usr/local/share/ag-identity/ldap-events.awk
RUN chmod 0755 /usr/local/sbin/start-ldap
