#!/bin/bash
set -e

echo "========================================"
echo "REMOTE TEST SCRIPT"
echo "Host: $(hostname -I | awk '{print $1}')"
echo "User: $USER"
echo "Date: $(date)"
echo "========================================"
echo ""

DURATION=${1:-60}
DEVICE=${2:-vda}
TEST_FILE=${3:-/tmp/fio_test_file}

echo "Parameters:"
echo "  Duration: $DURATION seconds"
echo "  Device: $DEVICE"
echo "  Test file: $TEST_FILE"
echo ""

echo "Step 1: Creating test file..."
fallocate -l 1G $TEST_FILE
echo "Test file created: $TEST_FILE"
echo ""

echo "Step 2: Checking available devices..."
ls /sys/block/
echo ""
echo "vda device info:"
cat /sys/block/vda/dev 2>/dev/null || echo "vda not found"
echo ""

echo "Step 3: Starting I/O monitor in background..."
echo "  Command: sudo python3 /home/ubuntu/io_latency_monitor.py -d $DEVICE -t $DURATION -i 5"
echo ""

sudo python3 /home/ubuntu/io_latency_monitor.py -d $DEVICE -t $DURATION -i 5 > /tmp/io_monitor_results.txt 2>&1 &
MONITOR_PID=$!
echo "Monitor started with PID: $MONITOR_PID"
echo ""

echo "Step 4: Waiting for monitor to initialize..."
sleep 3

echo "Step 5: Starting FIO test..."
echo "  Command: fio randwrite test for 30 seconds"
echo ""

fio --name=randwrite --ioengine=libaio --direct=1 --rw=randwrite \
    --bs=4k --iodepth=64 --size=1G --numjobs=2 --runtime=30 \
    --time_based --group_reporting --filename=$TEST_FILE \
    > /tmp/fio_results.txt 2>&1

echo ""
echo "FIO test completed. FIO Results:"
echo "========================================"
cat /tmp/fio_results.txt
echo "========================================"
echo ""

echo "Step 6: Waiting for monitor to finish..."
sleep 35

echo "Step 7: Displaying monitor results..."
echo ""
echo "========================================"
echo "I/O MONITOR RESULTS"
echo "========================================"
if [ -f /tmp/io_monitor_results.txt ]; then
    cat /tmp/io_monitor_results.txt
else
    echo "ERROR: Monitor results file not found!"
fi
echo "========================================"
echo ""

echo "Step 8: Cleaning up..."
rm -f $TEST_FILE

echo ""
echo "========================================"
echo "TEST COMPLETED"
echo "Results saved to:"
echo "  - /tmp/io_monitor_results.txt"
echo "  - /tmp/fio_results.txt"
echo "========================================"
