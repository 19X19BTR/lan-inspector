#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""内网巡检工具的单元测试（标准库 unittest，不需要真的连外网）。"""
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lan_inspector.fingerprint import (  # noqa: E402
    advise, guess_category, should_probe_http,
)
from lan_inspector.report import write_csv, write_html  # noqa: E402
from lan_inspector.scanner import Fingerprint, ScanResult, grab_http_server, probe_port, scan  # noqa: E402
from lan_inspector.targets import (  # noqa: E402
    DEFAULT_PORT_SPEC, TargetError, build_plan, parse_ports, parse_targets,
)


class TestParseTargets(unittest.TestCase):
    def test_CIDR(self):
        hosts, truncated = parse_targets("192.168.1.0/30")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])
        self.assertFalse(truncated)

    def test_单IP(self):
        self.assertEqual(parse_targets("192.168.1.10")[0], ["192.168.1.10"])

    def test_末段区间(self):
        hosts, _ = parse_targets("192.168.1.10-13")
        self.assertEqual(hosts, ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13"])

    def test_完整区间(self):
        hosts, _ = parse_targets("10.0.0.1-10.0.0.3")
        self.assertEqual(len(hosts), 3)
        self.assertEqual(hosts[-1], "10.0.0.3")

    def test_超量截断(self):
        hosts, truncated = parse_targets("10.0.0.0/16", max_hosts=10)
        self.assertEqual(len(hosts), 10)
        self.assertTrue(truncated)

    def test_空目标报错(self):
        with self.assertRaises(TargetError):
            parse_targets("   ")

    def test_非法写法报错(self):
        with self.assertRaises(TargetError):
            parse_targets("192.168.1.999")
        with self.assertRaises(TargetError):
            parse_targets("abc")

    def test_区间反了报错(self):
        with self.assertRaises(TargetError):
            parse_targets("192.168.1.50-10")


class TestParsePorts(unittest.TestCase):
    def test_默认常用组(self):
        ports = parse_ports(None)
        self.assertEqual(ports, sorted({int(p) for p in DEFAULT_PORT_SPEC.split(",")}))
        self.assertIn(9100, ports)      # 打印机
        self.assertIn(554, ports)       # 摄像头

    def test_逗号列表(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_区间(self):
        self.assertEqual(parse_ports("20-23"), [20, 21, 22, 23])

    def test_混合去重排序(self):
        self.assertEqual(parse_ports("80,22-23,80,443"), [22, 23, 80, 443])

    def test_common可以混写(self):
        ports = parse_ports("common,1234")
        self.assertIn(1234, ports)
        self.assertIn(9100, ports)

    def test_区间反了报错(self):
        with self.assertRaises(TargetError):
            parse_ports("100-50")

    def test_端口越界报错(self):
        with self.assertRaises(TargetError):
            parse_ports("70000")


class TestBuildPlan(unittest.TestCase):
    def test_组合(self):
        plan = build_plan("192.168.1.0/30", "22,80")
        self.assertEqual(len(plan.targets), 2)
        self.assertEqual(plan.ports, [22, 80])
        self.assertEqual(plan.total_probes, 4)


class TestFingerprint(unittest.TestCase):
    def test_打印机组合(self):
        self.assertEqual(guess_category([9100, 631]), "打印机")

    def test_单个9100也算打印机(self):
        self.assertEqual(guess_category([9100]), "打印机")

    def test_摄像头(self):
        self.assertEqual(guess_category([554]), "监控摄像头（IPC）")

    def test_大华录像机(self):
        self.assertEqual(guess_category([37777]), "监控录像机（大华）")

    def test_群晖NAS(self):
        self.assertEqual(guess_category([5000, 5001]), "NAS（群晖）")

    def test_SMB共享(self):
        self.assertEqual(guess_category([445]), "NAS / Windows 文件共享")

    def test_Windows远程桌面(self):
        self.assertEqual(guess_category([3389]), "Windows 主机")

    def test_Server头优先于端口(self):
        # 有 5000 端口，但 Server 头说明是 AirPlay，就该判成 macOS
        self.assertIn("macOS", guess_category([5000], "AirTunes/960.13.25"))

    def test_Server头识别海康(self):
        self.assertIn("海康", guess_category([80], "Hikvision-Webs"))

    def test_无端口返回未知(self):
        self.assertEqual(guess_category([]), "未知设备")

    def test_该探HTTP的端口(self):
        self.assertEqual(should_probe_http([80, 9100]), 80)
        self.assertEqual(should_probe_http([5000]), 5000)
        self.assertIsNone(should_probe_http([22, 445]))


class TestAdvise(unittest.TestCase):
    def test_打印机建议(self):
        tips = advise("打印机", [9100, 631])
        self.assertTrue(any("驱动" in t for t in tips))
        self.assertTrue(any("白名单" in t for t in tips))

    def test_监控建议(self):
        tips = advise("监控摄像头（IPC）", [554])
        self.assertTrue(any("默认密码" in t for t in tips))

    def test_明文协议提醒(self):
        tips = advise("网络设备", [23])
        self.assertTrue(any("明文" in t for t in tips))

    def test_非NAS不误报群晖(self):
        tips = advise("macOS 主机（AirPlay 接收）", [5000, 445])
        self.assertFalse(any("群晖" in t for t in tips))

    def test_无风险时给兜底建议(self):
        self.assertTrue(advise("未知设备", [12345]))


class TestScanner(unittest.TestCase):
    """用本机临时监听的端口做真实探测，不碰外网。"""

    @classmethod
    def setUpClass(cls):
        cls.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.server.bind(("127.0.0.1", 0))
        cls.server.listen(5)
        cls.port = cls.server.getsockname()[1]
        cls._stop = threading.Event()

        def accept_loop():
            cls.server.settimeout(0.2)
            while not cls._stop.is_set():
                try:
                    conn, _ = cls.server.accept()
                    conn.close()
                except OSError:
                    continue

        cls.thread = threading.Thread(target=accept_loop, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls._stop.set()
        cls.server.close()

    def test_开着的端口能探到(self):
        self.assertTrue(probe_port("127.0.0.1", self.port, timeout=1.0))

    def test_关着的端口探不到(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        self.assertFalse(probe_port("127.0.0.1", closed_port, timeout=0.3))

    def test_scan返回开放端口(self):
        device = scan("127.0.0.1", [self.port], timeout=1.0)
        self.assertIsNotNone(device)
        self.assertIn(self.port, device.open_ports)
        self.assertTrue(device.recommendations)

    def test_scan全关返回None(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        self.assertIsNone(scan("127.0.0.1", [closed_port], timeout=0.3))

    def test_抓HTTP头失败不抛异常(self):
        self.assertEqual(grab_http_server("127.0.0.1", self.port, timeout=0.3), "")


class TestReport(unittest.TestCase):
    def _result(self):
        device = Fingerprint("192.168.1.10", [9100, 631], "打印机", "HP LaserJet",
                             ["打印机：确认驱动版本"])
        return ScanResult(devices=[device], probed=100, open_count=2, elapsed=1.2)

    def test_CSV内容(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(self._result(), Path(tmp) / "a.csv")
            text = path.read_text(encoding="utf-8-sig")
            self.assertIn("IP,设备类型", text)
            self.assertIn("192.168.1.10", text)
            self.assertIn("打印机", text)

    def test_CSV空结果只有表头(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_csv(ScanResult(), Path(tmp) / "a.csv")
            self.assertEqual(len(path.read_text(encoding="utf-8-sig").strip().splitlines()), 1)

    def test_HTML包含设备与建议(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_html(self._result(), Path(tmp) / "r.html", target_spec="192.168.1.0/24",
                             port_count=20)
            html = path.read_text(encoding="utf-8")
            self.assertIn("内网巡检报告", html)
            self.assertIn("192.168.1.10", html)
            self.assertIn("打印机", html)
            self.assertIn("192.168.1.0/24", html)

    def test_HTML转义(self):
        device = Fingerprint("10.0.0.1", [80], "<script>x</script>", "", [])
        with tempfile.TemporaryDirectory() as tmp:
            path = write_html(ScanResult(devices=[device]), Path(tmp) / "r.html")
            html = path.read_text(encoding="utf-8")
            self.assertNotIn("<script>x</script>", html)
            self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
