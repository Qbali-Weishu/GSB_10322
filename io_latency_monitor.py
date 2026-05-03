#!/usr/bin/env python3
"""
I/O Latency Monitor based on eBPF/BCC
Monitor block device I/O latency with P50, P99, P999 statistics
Group by process
"""

from __future__ import print_function
from bcc import BPF
from time import sleep, strftime
import argparse
import signal
import sys
from collections import defaultdict
from datetime import datetime

# eBPF program using tracepoints
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/blkdev.h>
#include <linux/sched.h>

struct io_data {
    u64 start;
    u32 pid;
    char comm[TASK_COMM_LEN];
    u64 sector;
    u32 bytes;
    u8 rwbs;
};

BPF_HASH(start, u64, struct io_data);

struct hist_key {
    u32 pid;
    char comm[TASK_COMM_LEN];
    u64 slot;
};

BPF_HISTOGRAM(hist, struct hist_key);

TRACEPOINT_PROBE(block, block_rq_issue) {
    u64 start_time = bpf_ktime_get_ns();
    struct io_data data = {};
    
    data.start = start_time;
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.sector = args->sector;
    data.bytes = args->bytes;
    data.rwbs = args->rwbs[0];
    
    u64 key = ((u64)args->dev << 32) | args->sector;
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
    
    hist.increment(histkey);
    
    start.delete(&key);
    return 0;
}
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description='I/O Latency Monitor - Track block device I/O latency'
    )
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

def calculate_percentiles_from_hist(hist_data):
    all_latencies = []
    
    for (pid, comm), slots in hist_data.items():
        for slot, count in slots.items():
            start_us = 1 << slot
            end_us = 1 << (slot + 1)
            avg_us = (start_us + end_us) / 2
            for _ in range(count):
                all_latencies.append(avg_us)
    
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

def calculate_process_stats(hist_data):
    process_stats = {}
    
    for (pid, comm), slots in hist_data.items():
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
            
            process_stats[(pid, comm)] = {
                'count': total_count,
                'avg': avg,
                'min': min_lat,
                'max': max_lat,
                'p50': p50,
                'p99': p99,
                'p999': p999,
                'slots': slots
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
    print("-" * 80)
    
    b = BPF(text=bpf_text)
    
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
            
            interval_hist[(pid, comm)][slot] += count
            total_hist_data[(pid, comm)][slot] += count
        
        hist.clear()
        
        interval_stats = calculate_process_stats(interval_hist)
        
        if interval_stats:
            print(f"\n{'=' * 80}")
            print(f"Interval #{interval_count} - {current_time}")
            print(f"{'=' * 80}")
            
            sorted_procs = sorted(interval_stats.items(), 
                                  key=lambda x: x[1]['count'], reverse=True)
            
            print(f"\n{'%-16s %-8s %-10s %-10s %-10s %-10s %-10s %-10s' % (
                'COMM', 'PID', 'COUNT', 'AVG(us)', 'P50(us)', 
                'P99(us)', 'P999(us)', 'MAX(us)')}")
            print(f"{'-' * 80}")
            
            for (pid, comm), stats in sorted_procs:
                print(f"{'%-16s %-8d %-10d %-10.1f %-10.1f %-10.1f %-10.1f %-10.1f' % (
                    comm[:15], pid, stats['count'], stats['avg'], 
                    stats['p50'], stats['p99'], stats['p999'], stats['max'])}")
            
            if args.verbose:
                print(f"\nLatency Distribution (us):")
                for (pid, comm), stats in sorted_procs:
                    print(f"\n  {comm} (PID {pid}):")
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
    
    total_stats = calculate_process_stats(total_hist_data)
    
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
    
    print(f"\n{'%-16s %-8s %-12s %-10s %-10s %-10s %-10s %-10s' % (
        'COMM', 'PID', 'TOTAL_COUNT', 'AVG(us)', 'P50(us)', 
        'P99(us)', 'P999(us)', 'MAX(us)')}")
    print(f"{'-' * 80}")
    
    sorted_total = sorted(total_stats.items(), 
                          key=lambda x: x[1]['count'], reverse=True)
    
    for (pid, comm), stats in sorted_total:
        print(f"{'%-16s %-8d %-12d %-10.1f %-10.1f %-10.1f %-10.1f %-10.1f' % (
            comm[:15], pid, stats['count'], stats['avg'], 
            stats['p50'], stats['p99'], stats['p999'], stats['max'])}")
    
    fio_procs = [(pid, comm, stats) for (pid, comm), stats in sorted_total 
                 if 'fio' in comm.lower()]
    
    if fio_procs:
        print(f"\n{'=' * 80}")
        print("FIO PROCESSES IDENTIFIED")
        print(f"{'=' * 80}")
        for pid, comm, stats in fio_procs:
            print(f"\nProcess: {comm} (PID: {pid})")
            print(f"  Total I/O Requests: {stats['count']:,}")
            print(f"  Average Latency: {stats['avg']:.1f} us")
            print(f"  Latency Percentiles:")
            print(f"    P50: {stats['p50']:.1f} us")
            print(f"    P99: {stats['p99']:.1f} us")
            print(f"    P999: {stats['p999']:.1f} us")
            print(f"  Latency Range: {stats['min']:.1f} - {stats['max']:.1f} us")
    
    print(f"\n{'=' * 80}")
    print("Monitoring completed successfully.")
    print(f"{'=' * 80}")

if __name__ == "__main__":
    main()
