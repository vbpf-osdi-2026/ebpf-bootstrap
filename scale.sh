#!/bin/bash

# Test eBPF program scaling: run multiple instances
# Usage: ./scale.sh [program] [max_scale]

set -e

# Check if running as superuser
check_superuser() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "Error: eBPF operations require superuser privileges"
        echo "Please run with: sudo $0 $*"
        exit 1
    fi
}

check_superuser

PROGRAM="${1:-./build/kprobe}"
MAX_SCALE="${2:-4}"

if [ ! -x "$PROGRAM" ]; then
    echo "Error: $PROGRAM not executable"
    exit 1
fi

echo "Testing $PROGRAM scaling up to $MAX_SCALE instances"

scale=1
while [ $scale -le $MAX_SCALE ]; do
    echo -n "Scale $scale: "

    pids=()
    started=0

    # Start instances
    for i in $(seq 1 $scale); do
        if "$PROGRAM" &>/dev/null & then
            pids+=($!)
            started=$((started + 1))
        fi
    done

    sleep 5

    # Stop instances
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done

    sleep 2

    echo "$started/$scale started"
    [ $started -ne $scale ] && break

    scale=$((scale * 2))
done

echo "Maximum successful scale: $((scale / 2))"
