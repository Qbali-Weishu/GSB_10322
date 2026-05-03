#!/bin/bash
set -e

echo "========================================"
echo "FIO TEST SCRIPT ON REMOTE SERVER"
echo "Host: $(hostname)"
echo "Date: $(date)"
echo "========================================"
echo ""

# 创建测试文件
echo "Creating 1G test file..."
fallocate -l 1G /tmp/fio_test_file
echo "Test file created: /tmp/fio_test_file"
echo ""

# 检查可用设备
echo "Available block devices:"
ls /sys/block/
echo ""

echo "vda device info (major:minor):"
cat /sys/block/vda/dev
echo ""

# 运行监控器（在后台，运行60秒）
echo "Starting I/O Latency Monitor with:"
echo "  - Device filter: -d vda"
echo "  - Path grouping: -p"
echo "  - Duration: 60 seconds"
echo "  - Interval: 5 seconds"
echo ""

sudo python3 /home/ubuntu/io_latency_monitor.py -d vda -p -t 60 -i 5 > /tmp/io_monitor_final.txt 2>&1 &
MONITOR_PID=$!
echo "Monitor started with PID: $MONITOR_PID"
echo ""

# 等待监控器启动
sleep 3

# 运行FIO测试
echo "========================================"
echo "Running FIO Random Write Test (30 seconds)"
echo "========================================"
echo ""

fio --name=randwrite --ioengine=libaio --direct=1 --rw=randwrite \
    --bs=4k --iodepth=64 --size=1G --numjobs=2 --runtime=30 \
    --time_based --group_reporting --filename=/tmp/fio_test_file

echo ""
echo "FIO test completed."
echo ""

# 等待监控器完成
echo "Waiting for monitor to finish (remaining time)..."
sleep 35

# 显示监控器结果
echo ""
echo "========================================"
echo "I/O MONITOR RESULTS:"
echo "========================================"
if [ -f /tmp/io_monitor_final.txt ]; then
    cat /tmp/io_monitor_final.txt
else
    echo "ERROR: Monitor result file not found!"
fi

# 清理
rm -f /tmp/fio_test_file

echo ""
echo "========================================"
echo "TEST COMPLETED"
echo "========================================"
