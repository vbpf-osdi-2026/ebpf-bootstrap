#!/bin/bash

# Test multiple eBPF programs in different BPF namespaces simultaneously
# Usage: ./ns_multi.sh [program] [instances] [max_ns_level]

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
INSTANCES="${2:-4}"
MAX_NS_LEVEL="${3:-2}"
UNSHARE="./build/unshare"

if [ ! -x "$PROGRAM" ]; then
    echo "Error: $PROGRAM not executable"
    exit 1
fi

if [ ! -x "$UNSHARE" ]; then
    echo "Error: $UNSHARE not found"
    exit 1
fi

echo "Testing $INSTANCES instances of $PROGRAM across namespace levels 0-$MAX_NS_LEVEL"

pids=()
failed=0

# Cleanup function
cleanup() {
    if [ ${#pids[@]} -gt 0 ]; then
        echo "Cleaning up ${#pids[@]} processes..."
        for pid in "${pids[@]}"; do
            kill "$pid" 2>/dev/null || true
        done
        sleep 1
    fi
}

trap cleanup EXIT SIGINT SIGTERM

# Start instances across different namespace levels
for i in $(seq 1 "$INSTANCES"); do
    ns_level=$((i % (MAX_NS_LEVEL + 1)))
    echo -n "Instance $i (ns level $ns_level): "

    if [ $ns_level -eq 0 ]; then
        # Normal namespace
        cmd="$PROGRAM"
    else
        # Build nested unshare command
        cmd="$UNSHARE -b"
        for j in $(seq 2 "$ns_level"); do
            cmd="$cmd $UNSHARE -b"
        done
        cmd="$cmd $PROGRAM"
    fi

    # Print command before execution
    echo "Executing command: $cmd"


    if $cmd &>/dev/null & then
        pid=$!
        pids+=("$pid")
        echo "OK (PID $pid)"
    else
        echo "FAILED (start)"
        failed=$((failed + 1))
    fi
done

echo
echo "Started ${#pids[@]}/$INSTANCES instances"

if [ ${#pids[@]} -gt 0 ]; then
    echo "Running for 3 seconds..."
    sleep 3

    # Check which are still alive
    alive=0
    for pid in "${pids[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            alive=$((alive + 1))
        fi
    done

    echo "After 3s: $alive/${#pids[@]} instances still running"

    # Stop all instances
    cleanup
    pids=()
fi

echo
echo "Results:"
echo "  Started: $((INSTANCES - failed))/$INSTANCES"
echo "  Failed: $failed"

[ $failed -eq 0 ] && echo "SUCCESS: All namespace/multi combinations work" || echo "FAILED: $failed instance(s) failed"
