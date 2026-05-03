#!/usr/bin/env python3
"""
I/O Latency Monitor
Features:
- Block layer tracing using eBPF tracepoints
- Improved percentile calculation with interpolation
- Process and filesystem path grouping
- Device filtering support
"""

from __future__ import print_function
from bcc import BPF
from time import sleep, strftime
import argparse
import signal
import sys
import os
from collections import defaultdict
from datetime import datetime

# eBPF program using block tracepoints
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/blkdev.h>
#include <linux/sched.h>

struct io_data {
    u64 start;
    u32 pid;
    char comm[TASK_COMM_LEN];
    u64 bytes;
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
    data.bytes = args->bytes;
    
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
    
    u32 dev = args->dev;
    u32 major = dev >> 20;
    u32 minor = dev & ((1 << 20) - 1);
    
    struct hist_key histkey = {};
    histkey.pid = data->pid;
    __builtin_memcpy(&histkey.comm, &data->comm, sizeof(histkey.comm));
    histkey.slot = bpf_log2l(usecs);
    histkey.dev_major = major;
    histkey.dev_minor = minor;
    
    hist.increment(histkey);
    
    start.delete(&key);
    return 0;
}
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description='I/O Latency Monitor - Block Layer Tracing'
    )
    parser.add_argument('-d', '--device', type=str, default='',
                        help='Block device to monitor (e.g., sda, vda, nvme0n1)')
    parser.add_argument('-t', '--time', type=int, default=30,
                        help='Duration to run in seconds (default: 30)')
    parser.add_argument('-i', '--interval', type=int, default=5,
                        help='Print interval in seconds (default: 5)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show detailed latency distribution')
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

def get_process_file_paths(pid):
    paths = []
    try:
        fd_dir = f'/proc/{pid}/fd'
        if os.path.exists(fd_dir):
            for fd in os.listdir(fd_dir):
                try:
                    fd_path = os.path.join(fd_dir, fd)
                    if os.path.islink(fd_path):
                        target = os.readlink(fd_path)
                        if target.startswith('/') and not target.startswith('/proc'):
                            paths.append(target)
                except:
                    pass
    except:
        pass
    return list(set(paths))

def calculate_percentiles(latencies):
    if not latencies:
        return None, None, None, 0, 0, 0, 0
    
    latencies.sort()
    n = len(latencies)
    
    def get_percentile(p):
        idx = int(n * p)
        if idx >= n:
            idx = n - 1
        return latencies[idx]
    
    p50 = get_percentile(0.5)
    p99 = get_percentile(0.99)
    p999 = get_percentile(0.999)
    
    avg = sum(latencies) / n
    min_lat = latencies[0]
    max_lat = latencies[-1]
    
    return p50, p99, p999, avg, min_lat, max_lat, n

def calculate_percentiles_from_histogram(slots, use_interpolation=True):
    latencies = []
    
    for slot, count in slots.items():
        start_us = 1 << slot
        end_us = 1 << (slot + 1)
        
        if use_interpolation:
            for i in range(count):
                position = (i + 0.5) / count
                latency = start_us + position * (end_us - start_us)
                latencies.append(latency)
        else:
            avg_us = (start_us + end_us) / 2
            latencies.extend([avg_us for _ in range(count)])
    
    return calculate_percentiles(latencies)

def main():
    global interrupted
    interrupted = False
    
    args = parse_args()
    
    signal.signal(signal.SIGINT, signal_handler)
    
    print("=" * 80)
    print("I/O Latency Monitor (eBPF Block Layer)")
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
            print(f"Warning: Could not find device {args.device}")
            print(f"Available devices: {[d[0] for d in get_all_block_devices()]}")
    else:
        print("Monitoring all block devices")
    
    print("Successfully attached to block tracepoints.")
    print("-" * 80)
    print("\nTracing I/O requests... Press Ctrl+C to end early.")
    print("=" * 80)
    
    total_hist = defaultdict(lambda: defaultdict(int))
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
            
            key = (pid, comm, major, minor)
            interval_hist[key][slot] += count
            total_hist[key][slot] += count
        
        hist.clear()
        
        if interval_hist:
            print(f"\n{'=' * 80}")
            print(f"Interval #{interval_count} - {current_time}")
            print(f"{'=' * 80}")
            
            sorted_procs = sorted(interval_hist.items(), 
                                  key=lambda x: sum(x[1].values()), reverse=True)
            
            print(f"\n{'%-16s %-8s %-8s %-10s %-10s %-10s %-10s %-10s' % (
                'COMM', 'PID', 'DEV', 'COUNT', 'AVG(us)', 'P50(us)', 
                'P99(us)', 'MAX(us)')}")
            print(f"{'-' * 80}")
            
            for (pid, comm, major, minor), slots in sorted_procs:
                p50, p99, p999, avg, min_lat, max_lat, count = \
                    calculate_percentiles_from_histogram(slots, use_interpolation=True)
                
                dev_str = f"{major}:{minor}"
                print(f"{'%-16s %-8d %-8s %-10d %-10.1f %-10.1f %-10.1f %-10.1f' % (
                    comm[:15], pid, dev_str, count, avg, p50, p99, max_lat)}")
                
                if args.verbose:
                    print(f"  Latency Distribution:")
                    for slot, count in sorted(slots.items()):
                        start = 1 << slot
                        end = 1 << (slot + 1)
                        print(f"    {start:8d} -> {end:8d} us: {count:6d} requests")
        
        elapsed = (datetime.now() - start_time).total_seconds()
    
    print(f"\n\n{'=' * 80}")
    print("FINAL SUMMARY REPORT")
    print(f"{'=' * 80}")
    print(f"End Time: {strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Total Duration: {elapsed:.1f} seconds")
    
    if not total_hist:
        print("\nNo I/O requests captured during monitoring.")
        print(f"{'=' * 80}")
        return
    
    overall_p50, overall_p99, overall_p999, overall_avg, overall_min, overall_max, total_count = \
        calculate_percentiles_from_histogram(
            {k: v for d in total_hist.values() for k, v in d.items()},
            use_interpolation=True
        )
    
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
    
    process_stats = {}
    
    for (pid, comm, major, minor), slots in total_hist.items():
        p50, p99, p999, avg, min_lat, max_lat, count = \
            calculate_percentiles_from_histogram(slots, use_interpolation=True)
        
        process_stats[(pid, comm, major, minor)] = {
            'slots': slots,
            'p50': p50,
            'p99': p99,
            'p999': p999,
            'avg': avg,
            'min': min_lat,
            'max': max_lat,
            'count': count,
        }
    
    sorted_procs = sorted(process_stats.items(), 
                          key=lambda x: x[1]['count'], reverse=True)
    
    print(f"\n{'%-16s %-8s %-8s %-12s %-10s %-10s %-10s %-10s %-10s' % (
        'COMM', 'PID', 'DEV', 'TOTAL_COUNT', 'AVG(us)', 'P50(us)', 
        'P99(us)', 'P999(us)', 'MAX(us)')}")
    print(f"{'-' * 80}")
    
    process_path_map = {}
    fio_procs = []
    
    for (pid, comm, major, minor), stats in sorted_procs:
        dev_str = f"{major}:{minor}"
        print(f"{'%-16s %-8d %-8s %-12d %-10.1f %-10.1f %-10.1f %-10.1f %-10.1f' % (
            comm[:15], pid, dev_str, stats['count'], stats['avg'], 
            stats['p50'], stats['p99'], stats['p999'], stats['max'])}")
        
        paths = get_process_file_paths(pid)
        process_path_map[(pid, comm)] = {
            'paths': paths,
            'stats': stats,
        }
        
        if 'fio' in comm.lower():
            fio_procs.append((pid, comm, paths, stats))
    
    print(f"\n{'=' * 80}")
    print("FILESYSTEM PATH GROUPING")
    print("=" * 80)
    
    path_stats = defaultdict(lambda: {'slots': defaultdict(int), 'processes': set()})
    
    for (pid, comm), info in process_path_map.items():
        for path in info['paths']:
            path_stats[path]['processes'].add((pid, comm))
            for slot, count in info['stats']['slots'].items():
                path_stats[path]['slots'][slot] += count
    
    if path_stats:
        sorted_paths = sorted(path_stats.items(), 
                              key=lambda x: sum(x[1]['slots'].values()), reverse=True)
        
        print(f"\n{'%-35s %-10s %-10s %-10s %-10s %-10s %-20s' % (
            'PATH', 'COUNT', 'AVG(us)', 'P50(us)', 
            'P99(us)', 'P999(us)', 'PROCESSES')}")
        print(f"{'-' * 80}")
        
        for path, info in sorted_paths:
            if info['slots']:
                p50, p99, p999, avg, min_lat, max_lat, count = \
                    calculate_percentiles_from_histogram(info['slots'], use_interpolation=True)
                
                path_display = path[:33] + '..' if len(path) > 35 else path
                procs_str = ', '.join([f"{c}({p})" for p, c in info['processes']])
                procs_display = procs_str[:18] + '..' if len(procs_str) > 20 else procs_str
                
                print(f"{'%-35s %-10d %-10.1f %-10.1f %-10.1f %-10.1f %-20s' % (
                    path_display, count, avg, p50, p99, p999, procs_display)}")
    else:
        print("\nNo filesystem paths could be resolved.")
    
    if fio_procs:
        print(f"\n{'=' * 80}")
        print("FIO PROCESSES IDENTIFIED")
        print(f"{'=' * 80}")
        for pid, comm, paths, stats in fio_procs:
            print(f"\nProcess: {comm} (PID: {pid})")
            print(f"  Total I/O Requests: {stats['count']:,}")
            print(f"  Average Latency: {stats['avg']:.1f} us")
            print(f"  Latency Percentiles:")
            print(f"    P50: {stats['p50']:.1f} us")
            print(f"    P99: {stats['p99']:.1f} us")
            print(f"    P999: {stats['p999']:.1f} us")
            print(f"  Latency Range: {stats['min']:.1f} - {stats['max']:.1f} us")
            
            if paths:
                print(f"  Filesystem paths:")
                for path in paths:
                    print(f"    - {path}")
    
    print(f"\n{'=' * 80}")
    print("Monitoring completed successfully.")
    print(f"{'=' * 80}")

if __name__ == "__main__":
    main()
