FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsmasq-base \
    dnsutils \
    iproute2 \
    iputils-ping \
    procps \
    curl \
    python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/aglab

COPY configs/ /opt/aglab/configs/
COPY www/ /opt/aglab/www/
COPY start-role /opt/aglab/start-role

RUN chmod +x /opt/aglab/start-role \
    && mkdir -p /var/lib/misc \
    && for f in /opt/aglab/configs/*.conf; do \
        dnsmasq --test --conf-file="$f" || exit 1; \
    done

VOLUME ["/var/lib/misc"]

CMD ["/bin/bash"]
