FROM ag-campus-identity:0.5.0-phase5c

LABEL org.opencontainers.image.version="0.5.0-phase5d"
COPY linux-lookup.acl /etc/ag-identity/linux-lookup.acl

# Retain the Phase 5C rules and insert the service-specific rules before them.
RUN sed -i '/^access to attrs=userPassword/i include /etc/ag-identity/linux-lookup.acl\n' \
    /etc/ag-identity/slapd-tls.conf
