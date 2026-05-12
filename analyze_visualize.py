#!/usr/bin/env python3
"""
analyze_visualize.py
从 pcap 文件生成流量统计与网络拓扑可视化。
用法：
    python analyze_visualize.py --pcap capture.pcap --out-prefix result --topn 30
生成:
 - result_graph.png   (静态 networkx 图)
 - result_graph.html  (交互，可缩放，可拖动)
 - result_stats.csv   (简单表格：ip, bytes, pkts)
"""

import argparse
from collections import defaultdict, Counter
from scapy.all import PcapReader
import networkx as nx
import matplotlib.pyplot as plt
import pandas as pd
from pyvis.network import Network
from tqdm import tqdm

def build_graph_from_pcap(pcap_file, max_packets=None):
    bytes_by_ip = defaultdict(int)
    pkts_by_ip = defaultdict(int)
    proto_counter = Counter()
    flows = defaultdict(lambda: {'bytes':0,'pkts':0})

    rd = PcapReader(pcap_file)
    count = 0
    for pkt in rd:
        count += 1
        if max_packets and count > max_packets:
            break
        try:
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
                if getattr(pkt, 'src', None):
                    src = pkt.src
                if getattr(pkt, 'dst', None):
                    dst = pkt.dst

            if src:
                bytes_by_ip[src] += length
                pkts_by_ip[src] += 1
            if dst:
                # 可选：视为接收方
                pass
            proto_counter[str(proto)] += 1
            if src and dst:
                flows[(src, dst)]['bytes'] += length
                flows[(src, dst)]['pkts'] += 1
        except Exception:
            continue
    rd.close()
    return bytes_by_ip, pkts_by_ip, proto_counter, flows

def plot_static_graph(bytes_by_ip, flows, out_png, topn=50):
    # 只选择 topn 节点来绘图以免图过大
    top_nodes = sorted(bytes_by_ip.items(), key=lambda x: x[1], reverse=True)[:topn]
    nodes = set([n for n,_ in top_nodes])
    G = nx.DiGraph()
    for n, b in top_nodes:
        G.add_node(n, bytes=b)

    # add edges if both endpoints in nodes
    for (s,d), meta in flows.items():
        if s in nodes and d in nodes:
            G.add_edge(s,d, weight=meta['bytes'], pkts=meta['pkts'])

    # layout
    pos = nx.spring_layout(G, k=0.5, seed=42)

    node_sizes = [max(100, G.nodes[n]['bytes']**0.5) for n in G.nodes()]
    edge_widths = [max(0.5, G[u][v]['weight']**0.3/10) for u,v in G.edges()]

    plt.figure(figsize=(12,10))
    nx.draw_networkx_nodes(G, pos, node_size=node_sizes)
    nx.draw_networkx_edges(G, pos, width=edge_widths, arrowstyle='->', arrowsize=8)
    nx.draw_networkx_labels(G, pos, font_size=8)
    plt.title("Network Communication Graph (top nodes)")
    plt.axis('off')
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()
    print("Saved static graph to", out_png)

def build_pyvis_html(bytes_by_ip, flows, out_html, topn=100):
    top_nodes = sorted(bytes_by_ip.items(), key=lambda x: x[1], reverse=True)[:topn]
    nodes = set([n for n,_ in top_nodes])
    net = Network(height='800px', width='100%', directed=True, notebook=False)
    # add nodes
    max_bytes = max(b for _,b in top_nodes) if top_nodes else 1
    for n,b in top_nodes:
        size = 10 + 40*(b/max_bytes)
        title = f"{n}<br>bytes: {b}"
        net.add_node(n, label=n, title=title, value=b, size=size)

    # add edges
    for (s,d), meta in flows.items():
        if s in nodes and d in nodes:
            weight = meta['bytes']
            title = f"bytes: {meta['bytes']}<br>pkts: {meta['pkts']}"
            net.add_edge(s,d, value=weight, title=title)

    net.show_buttons(filter_=['physics'])
    net.toggle_physics(True)
    net.show(out_html)
    print("Saved interactive HTML to", out_html)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--out-prefix", default="result")
    parser.add_argument("--topn", type=int, default=50)
    parser.add_argument("--max-packets", type=int, default=0, help="仅读取前 n 个包，0 表示全部")
    args = parser.parse_args()

    max_p = args.max_packets if args.max_packets > 0 else None
    print("Analyzing pcap:", args.pcap)
    bytes_by_ip, pkts_by_ip, proto_counter, flows = build_graph_from_pcap(args.pcap, max_packets=max_p)

    # 输出统计表
    rows = []
    for ip, b in bytes_by_ip.items():
        rows.append({"ip": ip, "bytes": b, "pkts": pkts_by_ip.get(ip,0)})
    df = pd.DataFrame(rows).sort_values("bytes", ascending=False)
    stats_csv = args.out_prefix + "_stats.csv"
    df.to_csv(stats_csv, index=False)
    print("Saved stats to", stats_csv)
    print("Top protocols:", proto_counter.most_common(10))

    # 静态图
    out_png = args.out_prefix + "_graph.png"
    plot_static_graph(bytes_by_ip, flows, out_png, topn=args.topn)

    # 交互 HTML
    out_html = args.out_prefix + "_graph.html"
    build_pyvis_html(bytes_by_ip, flows, out_html, topn=args.topn)

if __name__ == "__main__":
    main()
