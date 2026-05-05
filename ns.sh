#!/bin/bash

# Test eBPF program in normal vs multi-level BPF namespaces
# Usage: ./ns.sh [program] [max_levels]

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
MAX_LEVELS="${2:-3}"
UNSHARE="./build/unshare"

if [ ! -x "$PROGRAM" ]; then
    echo "Error: $PROGRAM not executable"
    exit 1
fi

if [ ! -x "$UNSHARE" ]; then
    echo "Error: $UNSHARE not found"
    exit 1
fi

echo "Testing $PROGRAM: normal + $MAX_LEVELS levels of BPF namespace nesting"

failed=0

# Test normal namespace
echo -n "Level 0 (normal): "
if "$PROGRAM" &>/dev/null & then
    pid=$!
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        echo "OK"
    else
        echo "FAILED (died)"
        failed=$((failed + 1))
    fi
else
    echo "FAILED (start)"
    failed=$((failed + 1))
fi

# Test nested BPF namespaces
for level in $(seq 1 "$MAX_LEVELS"); do
    echo -n "Level $level (ns): "
    
    # Build nested unshare command
    cmd="$UNSHARE -b"
    for i in $(seq 2 "$level"); do
        cmd="$cmd $UNSHARE -b"
    done
    cmd="$cmd $PROGRAM"
    
    if $cmd &>/dev/null & then
        pid=$!
        sleep 1
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            echo "OK"
        else
            echo "FAILED (died)"
            failed=$((failed + 1))
        fi
    else
        echo "FAILED (start)"
        failed=$((failed + 1))
        break
    fi
done

echo
total=$((MAX_LEVELS + 1))
passed=$((total - failed))
echo "Results: $passed/$total levels passed"
[ $failed -eq 0 ] && echo "SUCCESS: All namespace levels work" || echo "FAILED: $failed level(s) failed"
