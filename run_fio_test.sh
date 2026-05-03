#!/bin/bash

echo "========================================="
echo "FIO Random Write Test Script"
echo "========================================="
echo ""

FIO_FILE="/tmp/fio_test_file"
FIO_CONFIG="./fio_randwrite.fio"

echo "Step 1: Creating test file (1G)..."
fallocate -l 1G $FIO_FILE 2>/dev/null || dd if=/dev/zero of=$FIO_FILE bs=1G count=1 2>/dev/null
echo "Test file created: $FIO_FILE"
echo ""

echo "Step 2: Running FIO random write test..."
echo "This will run for approximately 30 seconds..."
echo ""

fio --name=randwrite --ioengine=libaio --direct=1 --rw=randwrite \
    --bs=4k --iodepth=32 --size=1G --numjobs=1 --runtime=30 \
    --time_based --group_reporting --filename=$FIO_FILE

echo ""
echo "========================================="
echo "FIO test completed!"
echo "========================================="
echo ""

echo "Step 3: Cleaning up test file..."
rm -f $FIO_FILE
echo "Test file removed."
echo ""

echo "Done."
