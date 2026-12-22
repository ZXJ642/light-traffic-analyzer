"""实时窗口切分与对齐逻辑的测试，不需要真实网卡。"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from live_monitor import LiveMonitor, display_width, pad


def tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=12345, dport=80, size=60):
    pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport)
    pkt = pkt / Raw(load=b"x" * max(size - len(pkt), 0))
    pkt.time = 1700000000.0
    return pkt


class WindowTest(unittest.TestCase):
    def test_first_tick_initializes_window(self):
        monitor = LiveMonitor("test0", window=1.0)
        self.assertIsNone(monitor.tick(now=100.0))
        self.assertEqual(monitor.window_start, 100.0)

    def test_window_not_due_yet(self):
        monitor = LiveMonitor("test0", window=1.0)
        monitor.tick(now=100.0)
        monitor.feed(tcp_packet())
        self.assertIsNone(monitor.tick(now=100.5))

    def test_due_window_counts_packets(self):
        monitor = LiveMonitor("test0", window=1.0)
        monitor.tick(now=100.0)
        for _ in range(3):
            monitor.feed(tcp_packet())
        row = monitor.tick(now=101.0)
        self.assertIsNotNone(row)
        self.assertEqual(row["packets"], 3)
        self.assertEqual(row["protocols"]["TCP"], 3)
        self.assertEqual(row["sources"][0][0], "10.0.0.1")

    def test_window_counters_reset(self):
        monitor = LiveMonitor("test0", window=1.0)
        monitor.tick(now=100.0)
        monitor.feed(tcp_packet())
        monitor.tick(now=101.0)
        row = monitor.tick(now=102.0)
        self.assertEqual(row["packets"], 0)

    def test_force_flush_leftover(self):
        monitor = LiveMonitor("test0", window=30.0)
        monitor.tick(now=100.0)
        monitor.feed(tcp_packet())
        row = monitor.tick(now=100.2, force=True)
        self.assertEqual(row["packets"], 1)

    def test_totals_stay_in_sync(self):
        monitor = LiveMonitor("test0", window=1.0)
        monitor.tick(now=100.0)
        for _ in range(5):
            monitor.feed(tcp_packet())
        self.assertEqual(monitor.total_packets, 5)
        self.assertEqual(monitor.protocol_counts["TCP"], 5)

    def test_live_source_label(self):
        monitor = LiveMonitor("WLAN", window=1.0)
        self.assertIn("WLAN", monitor.source_label)
        self.assertEqual(monitor.file_size, 0)


class WidthTest(unittest.TestCase):
    def test_display_width(self):
        self.assertEqual(display_width("abc"), 3)
        self.assertEqual(display_width("报文"), 4)

    def test_pad_aligns_chinese(self):
        self.assertEqual(display_width(pad("报文", 6)), 6)
        self.assertEqual(len(pad("abc", 6)), 6)
        self.assertEqual(pad("7", 3, "right"), "  7")


if __name__ == "__main__":
    unittest.main()
