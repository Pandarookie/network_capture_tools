#!/usr/bin/env python3
"""
capture.py
实时抓包并写入 pcap，基于 scapy.
用法示例：
    sudo python capture.py --iface eth0 --out capture.pcap --bpf "not tcp port 22" --report-interval 10
Windows: 以管理员权限运行，并把 --iface 设置为正确的接口名（可用 scapy.show_interfaces() 查看）
"""

import argparse
import time
from collections import defaultdict, Counter
from scapy.all import sniff, PcapWriter, conf, get_if_list
from threading import Thread, Event

def human_bytes(n):
    for unit in ['B','KB','MB','GB']:
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"

def packet_processor(pkt, writer, stats):
    try:
        # 可能没有 IP 层（如 ARP），所以保护性获取
        length = len(pkt)
        src = None
        dst = None
        proto = pkt.lastlayer().name
        if pkt.haslayer("IP"):
            src = pkt["IP"].src
            dst = pkt["IP"].dst
            proto = pkt["IP"].proto if "proto" in pkt["IP"].fields else proto
        elif pkt.haslayer("ARP"):
            src = pkt["ARP"].psrc
            dst = pkt["ARP"].pdst
            proto = "ARP"
        else:
            # fallback to MAC addresses
            if pkt.src:
                src = pkt.src
            if pkt.dst:
                dst = pkt.dst

        # write to pcap
        writer.write(pkt)

        # update stats
        if src:
            stats['bytes_by_ip'][src] += length
            stats['pkts_by_ip'][src] += 1
        if dst:
            stats['bytes_by_ip'][dst] += 0  # we keep only outgoing bytes for source; can be adapted
        stats['total_bytes'] += length
        stats['total_pkts'] += 1
        stats['proto_counter'][str(proto)] += 1
        if src and dst:
            stats['flows'][(src, dst)]['bytes'] += length
            stats['flows'][(src, dst)]['pkts'] += 1
    except Exception as e:
        # 保持健壮：不要因为单包解析失败就崩溃
        stats['errors'] += 1

def reporter(stop_event, stats, interval):
    while not stop_event.wait(interval):
        # 每 interval 秒打印一次 summary
        total_bytes = stats['total_bytes']
        total_pkts = stats['total_pkts']
        top_bytes = sorted(stats['bytes_by_ip'].items(), key=lambda x: x[1], reverse=True)[:10]
        print("="*40)
        print(f"Elapsed: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Total pkts: {total_pkts}, Total bytes: {human_bytes(total_bytes)}, Errors: {stats['errors']}")
        print("Top talkers (by bytes):")
        for ip, b in top_bytes:
            print(f"  {ip:20} {human_bytes(b)} {stats['pkts_by_ip'][ip]} pkts")
        print("Top protocols:", stats['proto_counter'].most_common(5))
        print("="*40)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default=None, help="抓包接口名（不指定则使用 scapy 的默认）")
    parser.add_argument("--out", default="capture.pcap", help="输出 pcap 文件")
    parser.add_argument("--bpf", default=None, help="BPF 过滤器，例如 'tcp and port 80' 或 'not port 22'")
    parser.add_argument("--report-interval", type=int, default=10, help="秒，打印统计间隔")
    parser.add_argument("--count", type=int, default=0, help="抓包包数，0 表示一直抓")
    args = parser.parse_args()

    # 如果用户传了 iface，但在 windows 下接口名称不直观，可以打印列表
    if args.iface is None:
        print("No iface specified. Using scapy default iface:", conf.iface)
    else:
        if args.iface not in get_if_list():
            print("Warning: iface not found in system interfaces. Available:", get_if_list())

    writer = PcapWriter(args.out, append=True, sync=True)

    stats = {
        'bytes_by_ip': defaultdict(int),
        'pkts_by_ip': defaultdict(int),
        'total_bytes': 0,
        'total_pkts': 0,
        'proto_counter': Counter(),
        'flows': defaultdict(lambda: {'bytes':0,'pkts':0}),
        'errors': 0
    }

    stop_event = Event()
    rep_thread = Thread(target=reporter, args=(stop_event, stats, args.report_interval), daemon=True)
    rep_thread.start()

    print("Starting sniff on iface:", args.iface or conf.iface, "BPF:", args.bpf, "writing to:", args.out)
    try:
        sniff(iface=args.iface, prn=lambda pkt: packet_processor(pkt, writer, stats),
              filter=args.bpf, store=False, count=args.count)
    except KeyboardInterrupt:
        print("Interrupted by user.")
    finally:
        stop_event.set()
        writer.close()
        print("Capture finished. Saved to", args.out)

if __name__ == "__main__":
    main()
