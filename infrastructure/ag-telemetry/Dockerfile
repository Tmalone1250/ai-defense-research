FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
        nftables \
        python3 \
        sqlite3 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/ag-telemetry /var/lib/ag-telemetry \
    && chmod 0700 /var/lib/ag-telemetry

COPY normalize.py storage.py server.py envelope.schema.json telemetry-guard.nft /opt/ag-telemetry/
COPY start-telemetry /opt/ag-telemetry/start-telemetry
RUN chmod 0755 /opt/ag-telemetry/start-telemetry

VOLUME ["/var/lib/ag-telemetry"]

CMD ["/opt/ag-telemetry/start-telemetry"]
