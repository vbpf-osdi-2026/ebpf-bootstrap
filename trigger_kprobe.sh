#!/bin/bash

# Script to trigger the kprobe eBPF program and show expected output
# The kprobe program tracks file deletion operations via do_unlinkat syscall

set -e

echo "=== Kprobe eBPF Program Trigger Script ==="
echo "This script will create and delete files to trigger the kprobe program"
echo ""
echo "Expected eBPF Output Format:"
echo "KPROBE ENTRY pid = <PID>, filename = <FILENAME>"
echo "KPROBE EXIT: pid = <PID>, ret = <RETURN_CODE>"
echo ""
echo "Example expected output:"
echo "KPROBE ENTRY pid = 1234, filename = test_file_1.txt"
echo "KPROBE EXIT: pid = 1234, ret = 0"
echo ""
echo "Make sure to run the kprobe program in another terminal first:"
echo "  sudo ./build/kprobe"
echo "Monitor output with: sudo cat /sys/kernel/debug/tracing/trace_pipe"
echo ""

# Create a temporary directory for test files
TEST_DIR="/tmp/kprobe_test_$$"
mkdir -p "$TEST_DIR"
echo "Created test directory: $TEST_DIR"

# Function to create and delete a file
trigger_deletion() {
    local filename="$1"
    local filepath="$TEST_DIR/$filename"

    echo "Creating file: $filepath"
    touch "$filepath"

    echo "Deleting file: $filepath (this should trigger kprobe)"
    rm "$filepath"
    echo "  -> Expected: KPROBE ENTRY pid = \$\$, filename = $filename"
    echo "  -> Expected: KPROBE EXIT: pid = \$\$, ret = 0"
}

echo ""
echo "Starting file deletion operations..."
echo ""

# Trigger multiple deletions with different filenames
for i in {1..3}; do
    echo "--- Deletion $i ---"
    trigger_deletion "test_file_$i.txt"
    sleep 1
    echo ""
done

# Clean up the test directory
echo "Cleaning up test directory..."
rmdir "$TEST_DIR"

echo ""
echo "=== Trigger script completed ==="
echo "The kprobe should have captured $(echo "3 + 1" | bc) deletion events (3 files + 1 directory)"
