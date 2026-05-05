// filepath: multi.sh
#!/bin/bash

# Exit on error, undefined variables, and pipe failures
set -euo pipefail

# Function to verify the script is running with root privileges
check_superuser() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo $0 $*"
    exit 1
  fi
}

# Enforce root privileges before continuing
check_superuser

# Ensure at least 2 arguments are provided (count and program)
if [ $# -lt 2 ]; then
  echo "Usage: $0 <count> -- <program> [args...]"
  exit 1
fi

# Extract the first argument as the instance count
COUNT="$1"
shift

# Validate that COUNT is a positive integer (no zero or negative numbers)
if ! [[ "$COUNT" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: count must be a positive integer"
  exit 1
fi

# Skip the optional '--' separator if present
[ "${1:-}" = "--" ] && shift

# Extract the program path to execute
PROGRAM="${1:-}"
shift || true  # Continue even if no more arguments exist
ARGS=("$@")    # Store remaining arguments as program arguments

# Verify the program exists and is executable
if [ -z "$PROGRAM" ] || [ ! -x "$PROGRAM" ]; then
  echo "Error: executable missing or not found ($PROGRAM)"
  exit 1
fi

# Array to track all spawned process IDs
PIDS=()

# Cleanup function to terminate all spawned processes
cleanup() {
  echo
  echo "Stopping all instances..."
  for pid in "${PIDS[@]}"; do
    # Attempt to kill each process, suppressing errors if already dead
    kill "$pid" 2>/dev/null && echo "Stopped $pid"
  done
}

# Register cleanup to run on script exit or interruption
trap cleanup EXIT SIGINT SIGTERM

# Display what will be executed
echo "Starting $COUNT instances of: $PROGRAM ${ARGS[*]}"
echo "Press Ctrl+C to stop"

# Launch the specified number of program instances in the background
for i in $(seq 1 "$COUNT"); do
  echo "Starting instance $i..."
  "$PROGRAM" "${ARGS[@]}" &  # Run in background
  PIDS+=("$!")               # Save the process ID
done

# Wait for all background processes to complete
wait

