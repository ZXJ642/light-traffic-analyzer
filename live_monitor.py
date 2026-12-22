"""实时抓包监控：边抓边按时间窗口输出统计，结束后复用离线报告流程。"""

import sys
import time
import unicodedata
from collections import Counter
from datetime import datetime

from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6

from traffic_parser import TrafficAnalyzer

PROTOCOL_ORDER = ("TCP", "UDP", "ICMP", "ARP", "DNS", "Other")

FAKE_IFACE_MARKERS = (
    "packet driver",
    "wfp",
    "qos packet scheduler",
    "filter driver",
    "lightweight filter",
    "light-weight filter",
    "virtual wifi",
    "wi-fi direct",
    "wan miniport",
    "npf_loopback",
    "teredo tunneling",
    "isatap",
    "km-test",
)


def display_width(text):
    """中文按 2 列宽计算，保证控制台表格对齐。"""
    width = 0
    for ch in str(text):
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def pad(text, width, align="left"):
    text = str(text)
    gap = max(width - display_width(text), 0)
    return text + " " * gap if align == "left" else " " * gap + text


def human_bps(bits):
    if bits >= 1_000_000_000:
        return f"{bits / 1_000_000_000:.2f} Gbps"
    if bits >= 1_000_000:
        return f"{bits / 1_000_000:.2f} Mbps"
    if bits >= 1_000:
        return f"{bits / 1_000:.2f} Kbps"
    return f"{bits:.0f} bps"


def human_bytes(size):
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def list_interfaces(include_fake=False):
    """列出可用网卡，默认过滤掉 Npcap 的虚拟过滤器。"""
    from scapy.all import conf

    rows = []
    for iface in conf.ifaces.values():
        name = getattr(iface, "name", "") or ""
        desc = getattr(iface, "description", "") or ""
        blob = f"{name} {desc}".lower()
        if not include_fake and any(marker in blob for marker in FAKE_IFACE_MARKERS):
            continue
        ips = getattr(iface, "ips", {}) or {}
        ipv4 = [str(ip) for ip in (ips.get(4) or [])]
        rows.append({
            "name": name,
            "desc": desc,
            "ipv4": ipv4,
            "mac": str(getattr(iface, "mac", "") or ""),
        })
    rows.sort(key=lambda item: (0 if item["ipv4"] else 1, item["name"].lower()))
    return rows


def print_interfaces(include_fake=False):
    rows = list_interfaces(include_fake=include_fake)
    if not rows:
        print("没有找到可用网卡。Windows 需先安装 Npcap，并以管理员身份运行。")
        return 1
    print()
    print(f"可用网卡（{len(rows)} 个）")
    print("-" * 96)
    print(f"  {pad('名称', 26)} {pad('IPv4', 17)} {pad('MAC', 19)} 描述")
    for row in rows:
        print(f"  {pad(row['name'], 26)} {pad(','.join(row['ipv4']) or '-', 17)} "
              f"{pad(row['mac'] or '-', 19)} {row['desc'][:40]}")
    print("-" * 96)
    print("用法：python main.py --live --iface <名称> --window 5 --duration 30")
    print()
    return 0


class LiveMonitor(TrafficAnalyzer):
    """在 TrafficAnalyzer 之上增加时间窗口切分，用于实时输出。"""

    def __init__(self, iface, window=5.0, ip_filter=None, proto_filter=None):
        super().__init__(path=None, ip_filter=ip_filter, proto_filter=proto_filter,
                         live_source=iface)
        self.window = max(float(window or 0), 0.5)
        self.window_start = None
        self.window_index = 0
        self.window_packets = 0
        self.window_bytes = 0
        self.window_protocols = Counter()
        self.window_sources = Counter()
        self.window_rows = []
        self.empty_windows = 0
        self.empty_hint_shown = False
        self.started_at = None

    def feed(self, pkt):
        if self.started_at is None:
            self.started_at = time.time()
        try:
            self._handle(pkt)
        except Exception:
            self.bad_packets += 1

    def _on_packet(self, pkt, category, size, timestamp):
        self.window_packets += 1
        self.window_bytes += size
        self.window_protocols[category] += 1
        if IP in pkt:
            self.window_sources[str(pkt[IP].src)] += 1
        elif IPv6 in pkt:
            self.window_sources[str(pkt[IPv6].src)] += 1

    def tick(self, now=None, force=False):
        """窗口到期就切出一个统计行，返回该行数据；未到期返回 None。"""
        moment = time.monotonic() if now is None else now
        if self.window_start is None:
            self.window_start = moment
            return None
        elapsed = moment - self.window_start
        if not force and elapsed < self.window:
            return None

        self.window_index += 1
        row = {
            "index": self.window_index,
            "clock": datetime.now().strftime("%H:%M:%S"),
            "packets": self.window_packets,
            "bytes": self.window_bytes,
            "seconds": round(elapsed, 2),
            "bps": (self.window_bytes * 8) / elapsed if elapsed > 0 else 0.0,
            "pps": self.window_packets / elapsed if elapsed > 0 else 0.0,
            "protocols": dict(self.window_protocols),
            "sources": self.window_sources.most_common(3),
        }
        self.window_rows.append(row)

        if row["packets"] == 0:
            self.empty_windows += 1
        else:
            self.empty_windows = 0
            self.empty_hint_shown = False

        self.window_packets = 0
        self.window_bytes = 0
        self.window_protocols = Counter()
        self.window_sources = Counter()
        self.window_start = moment
        return row

    def format_window(self, row):
        total = row["packets"] or 1
        parts = [f"{proto} {row['protocols'][proto] / total * 100:.0f}%"
                 for proto in PROTOCOL_ORDER if row["protocols"].get(proto)]
        proto_text = " ".join(parts[:3]) or "-"
        src_items = []
        for ip, count in row["sources"]:
            label = ip if len(ip) <= 20 else f"{ip[:17]}…"
            src_items.append(f"{label}({count})")
        src_text = "、".join(src_items) or "-"
        return " | ".join([
            pad(f"#{row['index']}", 4, "right"),
            pad(row["clock"], 9),
            pad(f"{row['packets']} 包", 11, "right"),
            pad(human_bytes(row["bytes"]), 10, "right"),
            pad(human_bps(row["bps"]), 11, "right"),
            pad(proto_text, 22),
            src_text,
        ])

    def print_banner(self, duration, bpf, max_packets):
        print()
        print("实时流量监控")
        print("-" * 96)
        print(f"网卡      : {self.live_source}")
        print(f"过滤器    : {bpf or '无（抓全部报文）'}")
        print(f"窗口      : {self.window:.1f} s 切一次统计")
        print(f"总时长    : {f'{duration:.0f} s' if duration else '不限（Ctrl+C 结束）'}"
              f"{f'，最多 {max_packets} 包' if max_packets else ''}")
        print("-" * 96)
        print(" | ".join([
            pad("窗口", 4, "right"), pad("时刻", 9), pad("报文", 11, "right"),
            pad("字节", 10, "right"), pad("速率", 11, "right"),
            pad("协议占比", 22), "活跃源 IP",
        ]))
        print("-" * 96)

    def print_window(self, row):
        print(self.format_window(row), flush=True)

    def empty_hint(self):
        """连续三个空窗口只提示一次，避免刷屏。"""
        if self.empty_windows < 3 or self.empty_hint_shown:
            return
        self.empty_hint_shown = True
        print(f"  提示：连续 {self.empty_windows} 个窗口未抓到报文。"
              "检查网卡名是否选对（--list-ifs 查看）、过滤器是否过严，"
              "或该网卡此刻确实没有流量。", flush=True)


def run_live(iface, duration=30.0, window=5.0, bpf=None, max_packets=0, quiet=False):
    """后台线程抓包，主线程按窗口节奏输出统计，返回累积完成的监控对象。"""
    from scapy.sendrecv import AsyncSniffer

    monitor = LiveMonitor(iface=iface, window=window)
    if not quiet:
        monitor.print_banner(duration, bpf, max_packets)

    sniffer = AsyncSniffer(iface=iface, prn=monitor.feed, store=False,
                           filter=bpf or None)
    try:
        sniffer.start()
    except Exception as exc:
        raise RuntimeError(
            f"启动抓包失败：{exc}\n"
            "常见原因：网卡名写错、未安装 Npcap、缺少管理员权限。"
        ) from exc

    start = time.monotonic()
    interrupted = False
    try:
        while True:
            time.sleep(0.2)
            row = monitor.tick()
            if row is not None and not quiet:
                monitor.print_window(row)
                monitor.empty_hint()
            elapsed = time.monotonic() - start
            if duration and elapsed >= duration:
                break
            if max_packets and monitor.total_packets >= max_packets:
                break
    except KeyboardInterrupt:
        interrupted = True
        if not quiet:
            print("\n收到 Ctrl+C，停止抓包，开始汇总...")
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass

    row = monitor.tick(force=True)
    if row is not None and not quiet:
        monitor.print_window(row)

    monitor.interrupted = interrupted
    return monitor
