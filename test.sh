#!/bin/bash

# Run all eBPF tests
# Usage: ./test.sh [program]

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

if [ ! -x "$PROGRAM" ]; then
    echo "Error: $PROGRAM not executable"
    echo "Available programs:"
    ls -la build/ 2>/dev/null | grep -E "(kprobe|sockfilter|raw_tracepoint)$" || true
    exit 1
fi

echo "Running eBPF test suite for $PROGRAM"
echo "=================================="

passed=0
failed=0

# Test 1: Scale test
echo "Running scale test..."
if ./scale.sh "$PROGRAM" 16; then
    echo "Scale test: PASSED"
    passed=$((passed + 1))
else
    echo "Scale test: FAILED"
    failed=$((failed + 1))
fi
echo

# Test 2: Lifecycle test
echo "Running lifecycle test..."
if ./cycle.sh "$PROGRAM" 5; then
    echo "Lifecycle test: PASSED"
    passed=$((passed + 1))
else
    echo "Lifecycle test: FAILED"
    failed=$((failed + 1))
fi
echo

# Test 3: Namespace test (if available)
if [ -x "./build/unshare" ]; then
    echo "Running namespace test..."
    if ./ns.sh "$PROGRAM" 3; then
        echo "Namespace test: PASSED"
        passed=$((passed + 1))
    else
        echo "Namespace test: FAILED"
        failed=$((failed + 1))
    fi
    echo

    # Test 4: Mixed namespace + multi-instance test
    echo "Running mixed namespace+multi test..."
    if ./ns_multi.sh "$PROGRAM" 4 2; then
        echo "Mixed test: PASSED"
        passed=$((passed + 1))
    else
        echo "Mixed test: FAILED"
        failed=$((failed + 1))
    fi
else
    echo "Namespace test: SKIPPED (unshare binary not found)"
    echo "Mixed test: SKIPPED (unshare binary not found)"
fi

echo
echo "Test Summary"
echo "============"
echo "Passed: $passed"
echo "Failed: $failed"
echo "Total:  $((passed + failed))"

[ $failed -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
