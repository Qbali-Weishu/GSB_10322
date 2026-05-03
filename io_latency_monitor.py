#!/usr/bin/env python3
"""
I/O Latency Monitor based on eBPF/BCC
Features:
- Track block device I/O latency with P50, P99, P999 statistics
- Group by process, filesystem path
- Support device filtering
- Accurate latency calculation aligned with FIO
"""

from __future__ import print_function
from bcc import BPF
from time import sleep, strftime
import argparse
import signal
import sys
import os
import re
from collections import defaultdict
from datetime import datetime

# eBPF program using tracepoints and kprobes
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/blkdev.h>
#include <linux/sched.h>
#include <linux/fs.h>

#define MAX_PATH_LEN 256
#define DEVICE_NAME_LEN 32

struct io_data {
    u64 start;
    u32 pid;
    char comm[TASK_COMM_LEN];
    u64 sector;
    u32 bytes;
    u8 rwbs;
    u32 dev_major;
    u32 dev_minor;
};

BPF_HASH(start, u64, struct io_data);

struct hist_key {
    u32 pid;
    char comm[TASK_COMM_LEN];
    u64 slot;
    u32 dev_major;
    u32 dev_minor;
};

BPF_HISTOGRAM(hist, struct hist_key);

struct dev_filter {
    u32 major;
    u32 minor;
    u8 enabled;
};

BPF_ARRAY(target_dev, struct dev_filter, 1);

TRACEPOINT_PROBE(block, block_rq_issue) {
    u64 start_time = bpf_ktime_get_ns();
    struct io_data data = {};
    
    u32 dev = args->dev;
    u32 major = dev >> 20;
    u32 minor = dev & ((1 << 20) - 1);
    
    u32 index = 0;
    struct dev_filter *filter = target_dev.lookup(&index);
    
    if (filter && filter->enabled) {
        if (filter->major != major || filter->minor != minor) {
            return 0;
        }
    }
    
    data.start = start_time;
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.sector = args->sector;
    data.bytes = args->bytes;
    data.rwbs = args->rwbs[0];
    data.dev_major = major;
    data.dev_minor = minor;
    
    u64 key = ((u64)dev << 32) | args->sector;
    start.update(&key, &data);
    
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_complete) {
    u64 key = ((u64)args->dev << 32) | args->sector;
    struct io_data *data = start.lookup(&key);
    
    if (data == 0) {
        return 0;
    }
    
    u64 delta = bpf_ktime_get_ns() - data->start;
    u64 usecs = delta / 1000;
    
    struct hist_key histkey = {};
    histkey.pid = data->pid;
    __builtin_memcpy(&histkey.comm, &data->comm, sizeof(histkey.comm));
    histkey.slot = bpf_log2l(usecs);
    histkey.dev_major = data->dev_major;
    histkey.dev_minor = data->dev_minor;
    
    hist.increment(histkey);
    
    start.delete(&key);
    return 0;
}
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description='I/O Latency Monitor - Track block device I/O latency'
    )
    parser.add_argument('-d', '--device', type=str, default='',
                        help='Block device to monitor (e.g., sda, vda, nvme0n1)')
    parser.add_argument('-t', '--time', type=int, default=30,
                        help='Duration to run in seconds (default: 30)')
    parser.add_argument('-i', '--interval', type=int, default=5,
                        help='Print interval in seconds (default: 5)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show detailed latency distribution')
    parser.add_argument('-p', '--path', action='store_true',
                        help='Show filesystem path grouping (if available)')
    return parser.parse_args()

def signal_handler(signum, frame):
    print("\n\nInterrupted by user. Generating final report...")
    global interrupted
    interrupted = True

def get_device_major_minor(device_name):
    try:
        with open(f'/sys/block/{device_name}/dev', 'r') as f:
            dev_str = f.read().strip()
            major, minor = map(int, dev_str.split(':'))
            return major, minor
    except Exception as e:
        print(f"Warning: Could not get device info for {device_name}: {e}")
        return None, None

def get_all_block_devices():
    devices = []
    try:
        for dev in os.listdir('/sys/block'):
            if not dev.startswith('loop') and not dev.startswith('ram'):
                try:
                    with open(f'/sys/block/{dev}/dev', 'r') as f:
                        dev_str = f.read().strip()
                        major, minor = map(int, dev_str.split(':'))
                        devices.append((dev, major, minor))
                except:
                    pass
    except:
        pass
    return devices

def get_mount_points():
    mounts = {}
    try:
        with open('/proc/mounts', 'r') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    device = parts[0]
                    mount_point = parts[1]
                    mounts[device] = mount_point
    except:
        pass
    return mounts

def get_process_filesystem_path(pid):
    paths = []
    try:
        fd_dir = f'/proc/{pid}/fd'
        if os.path.exists(fd_dir):
            for fd in os.listdir(fd_dir):
                try:
                    fd_path = os.path.join(fd_dir, fd)
                    if os.path.islink(fd_path):
                        target = os.readlink(fd_path)
                        if target.startswith('/') and not target.startswith('/proc') and not target.startswith('/dev'):
                            paths.append(target)
                except:
                    pass
    except:
        pass
    return list(set(paths))

def calculate_percentiles_from_hist(hist_data, use_actual_values=False):
    all_latencies = []
    
    for (pid, comm, major, minor), slots in hist_data.items():
        for slot, count in slots.items():
            if use_actual_values:
                all_latencies.extend([1 << slot for _ in range(count)])
            else:
                start_us = 1 << slot
                end_us = 1 << (slot + 1)
                avg_us = (start_us + end_us) / 2
                all_latencies.extend([avg_us for _ in range(count)])
    
    if not all_latencies:
        return None, None, None, 0, 0, 0, 0
    
    all_latencies.sort()
    n = len(all_latencies)
    
    p50_idx = int(n * 0.5)
    p99_idx = int(n * 0.99)
    p999_idx = int(n * 0.999)
    
    p50 = all_latencies[min(p50_idx, n-1)]
    p99 = all_latencies[min(p99_idx, n-1)]
    p999 = all_latencies[min(p999_idx, n-1)]
    
    avg = sum(all_latencies) / n
    min_lat = all_latencies[0]
    max_lat = all_latencies[-1]
    
    return p50, p99, p999, avg, min_lat, max_lat, n

def calculate_process_stats(hist_data, show_paths=False):
    process_stats = {}
    
    for (pid, comm, major, minor), slots in hist_data.items():
        latencies = []
        total_count = 0
        total_latency = 0
        min_lat = float('inf')
        max_lat = 0
        
        for slot, count in slots.items():
            start_us = 1 << slot
            end_us = 1 << (slot + 1)
            avg_us = (start_us + end_us) / 2
            
            for _ in range(count):
                latencies.append(avg_us)
            
            total_count += count
            total_latency += avg_us * count
            
            if start_us < min_lat:
                min_lat = start_us
            if end_us > max_lat:
                max_lat = end_us
        
        if latencies:
            latencies.sort()
            n = len(latencies)
            
            p50_idx = int(n * 0.5)
            p99_idx = int(n * 0.99)
            p999_idx = int(n * 0.999)
            
            p50 = latencies[min(p50_idx, n-1)]
            p99 = latencies[min(p99_idx, n-1)]
            p999 = latencies[min(p999_idx, n-1)]
            
            avg = total_latency / total_count if total_count > 0 else 0
            
            paths = []
            if show_paths:
                paths = get_process_filesystem_path(pid)
            
            process_stats[(pid, comm, major, minor)] = {
                'count': total_count,
                'avg': avg,
                'min': min_lat,
                'max': max_lat,
                'p50': p50,
                'p99': p99,
                'p999': p999,
                'slots': slots,
                'paths': paths
            }
    
    return process_stats

def main():
    global interrupted
    interrupted = False
    
    args = parse_args()
    
    signal.signal(signal.SIGINT, signal_handler)
    
    print("=" * 80)
    print("I/O Latency Monitor (eBPF/BCC)")
    print("Using block tracepoints: block_rq_issue, block_rq_complete")
    print("=" * 80)
    print(f"Start Time: {strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Duration: {args.time} seconds")
    print(f"Interval: {args.interval} seconds")
    
    b = BPF(text=bpf_text)
    
    if args.device:
        major, minor = get_device_major_minor(args.device)
        if major is not None:
            print(f"Filtering to device: {args.device} ({major}:{minor})")
            target_dev = b["target_dev"]
            index = 0
            target_dev[index] = type(target_dev.values()[0])(major=major, minor=minor, enabled=1)
        else:
            print(f"Warning: Could not find device {args.device}, monitoring all devices")
            print(f"Available devices: {[d[0] for d in get_all_block_devices()]}")
    else:
        print(f"Monitoring all block devices")
    
    if args.path:
        print(f"Filesystem path grouping enabled")
    
    print("-" * 80)
    
    print("Successfully attached to block tracepoints.")
    print("\nTracing I/O requests... Press Ctrl+C to end early.")
    print("=" * 80)
    
    total_hist_data = defaultdict(lambda: defaultdict(int))
    interval_count = 0
    
    start_time = datetime.now()
    elapsed = 0
    
    while elapsed < args.time and not interrupted:
        sleep_time = min(args.interval, args.time - elapsed)
        sleep(sleep_time)
        
        interval_count += 1
        current_time = strftime("%H:%M:%S")
        
        hist = b["hist"]
        
        interval_hist = defaultdict(lambda: defaultdict(int))
        
        for k, v in hist.items():
            pid = k.pid
            comm = k.comm.decode('utf-8', 'replace').rstrip('\x00')
            slot = k.slot
            count = v.value
            major = k.dev_major
            minor = k.dev_minor
            
            interval_hist[(pid, comm, major, minor)][slot] += count
            total_hist_data[(pid, comm, major, minor)][slot] += count
        
        hist.clear()
        
        interval_stats = calculate_process_stats(interval_hist, args.path)
        
        if interval_stats:
            print(f"\n{'=' * 80}")
            print(f"Interval #{interval_count} - {current_time}")
            print(f"{'=' * 80}")
            
            sorted_procs = sorted(interval_stats.items(), 
                                  key=lambda x: x[1]['count'], reverse=True)
            
            print(f"\n{'%-16s %-8s %-8s %-10s %-10s %-10s %-10s %-10s %-10s' % (
                'COMM', 'PID', 'DEV', 'COUNT', 'AVG(us)', 'P50(us)', 
                'P99(us)', 'P999(us)', 'MAX(us)')}")
            print(f"{'-' * 80}")
            
            for (pid, comm, major, minor), stats in sorted_procs:
                dev_str = f"{major}:{minor}"
                print(f"{'%-16s %-8d %-8s %-10d %-10.1f %-10.1f %-10.1f %-10.1f %-10.1f' % (
                    comm[:15], pid, dev_str, stats['count'], stats['avg'], 
                    stats['p50'], stats['p99'], stats['p999'], stats['max'])}")
                
                if args.path and stats['paths']:
                    for path in stats['paths'][:3]:
                        print(f"{'  Path: '}{path}")
            
            if args.verbose:
                print(f"\nLatency Distribution (us):")
                for (pid, comm, major, minor), stats in sorted_procs:
                    print(f"\n  {comm} (PID {pid}, Device {major}:{minor}):")
                    slots = sorted(stats['slots'].items())
                    for slot, count in slots:
                        start = 1 << slot
                        end = 1 << (slot + 1)
                        print(f"    {start:8d} -> {end:8d} us: {count:6d} requests")
        
        elapsed = (datetime.now() - start_time).total_seconds()
    
    print(f"\n\n{'=' * 80}")
    print("FINAL SUMMARY REPORT")
    print(f"{'=' * 80}")
    print(f"End Time: {strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Total Duration: {elapsed:.1f} seconds")
    
    total_stats = calculate_process_stats(total_hist_data, args.path)
    
    if not total_stats:
        print("\nNo I/O requests captured during monitoring.")
        print(f"{'=' * 80}")
        return
    
    overall_p50, overall_p99, overall_p999, overall_avg, overall_min, overall_max, total_count = \
        calculate_percentiles_from_hist(total_hist_data)
    
    print(f"\n{'=' * 80}")
    print("OVERALL I/O LATENCY STATISTICS")
    print(f"{'=' * 80}")
    print(f"Total I/O Requests: {total_count:,}")
    print(f"Average Latency: {overall_avg:.1f} us")
    print(f"Min Latency: {overall_min:.1f} us")
    print(f"Max Latency: {overall_max:.1f} us")
    print(f"P50 Latency: {overall_p50:.1f} us")
    print(f"P99 Latency: {overall_p99:.1f} us")
    print(f"P999 Latency: {overall_p999:.1f} us")
    
    print(f"\n{'=' * 80}")
    print("PROCESS SUMMARY (sorted by I/O count)")
    print(f"{'=' * 80}")
    
    print(f"\n{'%-16s %-8s %-8s %-12s %-10s %-10s %-10s %-10s %-10s' % (
        'COMM', 'PID', 'DEV', 'TOTAL_COUNT', 'AVG(us)', 'P50(us)', 
        'P99(us)', 'P999(us)', 'MAX(us)')}")
    print(f"{'-' * 80}")
    
    sorted_total = sorted(total_stats.items(), 
                          key=lambda x: x[1]['count'], reverse=True)
    
    for (pid, comm, major, minor), stats in sorted_total:
        dev_str = f"{major}:{minor}"
        print(f"{'%-16s %-8d %-8s %-12d %-10.1f %-10.1f %-10.1f %-10.1f %-10.1f' % (
            comm[:15], pid, dev_str, stats['count'], stats['avg'], 
            stats['p50'], stats['p99'], stats['p999'], stats['max'])}")
        
        if args.path and stats['paths']:
            print(f"  Filesystem paths:")
            for path in stats['paths']:
                print(f"    - {path}")
    
    fio_procs = [(pid, comm, major, minor, stats) for (pid, comm, major, minor), stats in sorted_total 
                 if 'fio' in comm.lower()]
    
    if fio_procs:
        print(f"\n{'=' * 80}")
        print("FIO PROCESSES IDENTIFIED")
        print(f"{'=' * 80}")
        for pid, comm, major, minor, stats in fio_procs:
            print(f"\nProcess: {comm} (PID: {pid}, Device: {major}:{minor})")
            print(f"  Total I/O Requests: {stats['count']:,}")
            print(f"  Average Latency: {stats['avg']:.1f} us")
            print(f"  Latency Percentiles:")
            print(f"    P50: {stats['p50']:.1f} us")
            print(f"    P99: {stats['p99']:.1f} us")
            print(f"    P999: {stats['p999']:.1f} us")
            print(f"  Latency Range: {stats['min']:.1f} - {stats['max']:.1f} us")
            
            if args.path and stats['paths']:
                print(f"  Filesystem paths:")
                for path in stats['paths']:
                    print(f"    - {path}")
    
    print(f"\n{'=' * 80}")
    print("Monitoring completed successfully.")
    print(f"{'=' * 80}")

if __name__ == "__main__":
    main()
