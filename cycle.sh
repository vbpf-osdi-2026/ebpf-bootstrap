#!/bin/bash

# Test eBPF program lifecycle: load → exit repeatedly
# Usage: ./cycle.sh [program] [cycles]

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
CYCLES="${2:-10}"

if [ ! -x "$PROGRAM" ]; then
    echo "Error: $PROGRAM not executable"
    exit 1
fi

if ! [[ "$CYCLES" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: cycles must be positive integer"
    exit 1
fi

echo "Testing $PROGRAM for $CYCLES cycles"

failed=0
for i in $(seq 1 "$CYCLES"); do
    echo -n "Cycle $i/$CYCLES: "

    if "$PROGRAM" &>/dev/null & then
        pid=$!
        sleep 0.5

        if kill -0 "$pid" 2>/dev/null && kill "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
            echo "OK"
        else
            echo "FAILED (process died)"
            failed=$((failed + 1))
        fi
    else
        echo "FAILED (start failed)"
        failed=$((failed + 1))
    fi
done

echo
echo "Results: $((CYCLES - failed))/$CYCLES passed"
[ $failed -eq 0 ] && echo "SUCCESS" || echo "FAILED"
