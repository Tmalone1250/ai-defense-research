#!/usr/bin/env bash

set -euo pipefail

BASE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT="361faef2-c723-4e5d-926b-b1f211ad9c9e"
PHASE="${1:-baseline}"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$BASE/$PHASE-$STAMP"

ROUTERS=(Campus1 Campus2 MainHQ Admin Tech)

# Ensure the external drive is mounted.
if ! mountpoint -q /mnt/toshiba; then
    echo "ERROR: Toshiba drive is not mounted."
    exit 1
fi

# Verify all five expected containers are running.
for router in "${ROUTERS[@]}"; do
    container="GNS3.${router}.${PROJECT}"

    if [[ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != "true" ]]; then
        echo "ERROR: $router is not available or running."
        exit 1
    fi
done

mkdir "$OUT"
mkdir -p "$OUT"/{configurations,interfaces,ospf,routing,system,connectivity}

echo "Collecting campus evidence..."
echo "Destination: $OUT"

date --iso-8601=seconds > "$OUT/collection-time.txt"

for router in "${ROUTERS[@]}"; do

    container="GNS3.${router}.${PROJECT}"

    echo "Collecting evidence from $router..."

    docker exec "$container" vtysh -c "show running-config" \
        > "$OUT/configurations/$router-running.conf"

    docker exec "$container" cat /etc/frr/frr.conf \
        > "$OUT/configurations/$router-saved.conf"

    docker exec "$container" vtysh -c "show interface brief" \
        > "$OUT/interfaces/$router.txt"

    docker exec "$container" vtysh -c "show ip ospf neighbor" \
        > "$OUT/ospf/$router-neighbors.txt"

    docker exec "$container" vtysh -c "show ip ospf interface" \
        > "$OUT/ospf/$router-interfaces.txt"

    docker exec "$container" vtysh -c "show ip ospf" \
        > "$OUT/ospf/$router-process.txt"

    docker exec "$container" vtysh -c "show ip route" \
        > "$OUT/routing/$router-full.txt"

    docker exec "$container" vtysh -c "show ip route ospf" \
        > "$OUT/routing/$router-ospf.txt"

    docker exec "$container" vtysh -c "show ip forward" \
        > "$OUT/system/$router-forwarding.txt"

    docker exec "$container" vtysh -c "show version" \
        > "$OUT/system/$router-version.txt"

    docker inspect \
        --format 'Image={{.Config.Image}}
ImageID={{.Image}}
StartedAt={{.State.StartedAt}}
Status={{.State.Status}}' \
        "$container" > "$OUT/system/$router-container.txt"

done

# Test reachability from Tech to the other four routers.
FAILED=0

for ip in 10.1.1.1 10.2.2.2 10.3.3.3 10.5.5.5; do
    echo "Testing connectivity to $ip..."

    if ! docker exec "GNS3.Tech.$PROJECT" ping -c 5 -W 2 "$ip" \
        > "$OUT/connectivity/Tech-to-$ip.txt" 2>&1; then
        echo "WARNING: Connectivity test to $ip failed."
        FAILED=1
    fi
done

echo "Evidence stored in: $OUT"

if [[ "$FAILED" -ne 0 ]]; then
    echo "Collection completed with connectivity failures."
    exit 1
fi

echo "Evidence collection completed successfully."
