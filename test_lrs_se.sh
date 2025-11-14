# !/bin/bash
set -e

echo "You must run this code in the root directory of current project"
echo "You are in $(pwd)"

cargo build --release

time=$(date +%Y%m%d_%H%M%S)
echo "Running lrs_se at $time"

if [ ! -d "./logs" ]; then
    mkdir logs
fi

if [ ! -d "./target/release" ]; then
    echo "Release directory not found. Please build the project first."
    exit 1
fi

repeat=100

# Check if running on macOS (taskset is Linux-only)
if [[ "$OSTYPE" == "darwin"* ]]; then
    # macOS: run directly without taskset
    ./target/release/lrs_se $repeat > ./logs/lrs_se_test_$time.log 2>&1
else
    # Linux: use taskset to bind to CPU 0
    taskset -c 0 ./target/release/lrs_se $repeat > ./logs/lrs_se_test_$time.log 2>&1
fi

if [ $? -ne 0 ]; then
    echo "lrs_se failed"
    exit 1
fi
echo "lrs_se succeeded"