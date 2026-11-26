"""并发 TCP 探测 + HTTP 头抓取。"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .fingerprint import Fingerprint, advise, guess_category, should_probe_http


@dataclass
class ScanResult:
    """一次扫描的完整结果。"""

    devices: list[Fingerprint] = field(default_factory=list)
    probed: int = 0
    open_count: int = 0
    truncated: bool = False
    elapsed: float = 0.0

    @property
    def device_count(self) -> int:
        return len(self.devices)


def probe_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """TCP connect 探测：连上就是开，其余都算关闭/过滤。

    不用 SYN 扫描——那需要 root + raw socket，运维现场用不上。
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            return sock.connect_ex((ip, port)) == 0
        except OSError:
            return False


def grab_http_server(ip: str, port: int, timeout: float = 1.0) -> str:
    """抓 HTTP 响应的 Server 头，识别设备类型最有用的一条线索。"""
    scheme = "https" if port in {443, 8443, 5001} else "http"
    request = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: lan-inspector\r\n\r\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.sendall(request.encode())
            data = sock.recv(1024).decode("latin-1", errors="ignore")
    except OSError:
        return ""

    if not data.startswith("HTTP"):
        # 有些设备（尤其摄像头）先吐一个 RTSP/私有头，能读到也算信息
        return data.split("\r\n")[0][:80] if data else ""

    for line in data.split("\r\n"):
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()[:80]
    return ""


def scan(ip: str, ports: list[int], timeout: float = 0.5) -> Fingerprint | None:
    """扫一台机器：返回开放的端口和判断结果，全关则返回 None。"""
    open_ports = [port for port in ports if probe_port(ip, port, timeout)]
    if not open_ports:
        return None

    server = ""
    probe_port_no = should_probe_http(open_ports)
    if probe_port_no:
        server = grab_http_server(ip, probe_port_no, timeout=max(timeout, 0.8))

    category = guess_category(open_ports, server)
    return Fingerprint(
        ip=ip,
        open_ports=open_ports,
        category=category,
        server=server,
        recommendations=advise(category, open_ports),
    )


def scan_network(targets: list[str], ports: list[int], *, timeout: float = 0.5,
                 workers: int = 64, on_device=None) -> ScanResult:
    """并发扫多个地址。on_device 回调可在扫到设备时立刻通知（CLI 用来实时打印）。"""
    import time

    started = time.time()
    result = ScanResult(probed=len(targets) * len(ports))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan, ip, ports, timeout): ip for ip in targets}
        for future in as_completed(futures):
            try:
                device = future.result()
            except Exception:  # 单台失败不影响整体
                continue
            if device:
                result.devices.append(device)
                result.open_count += len(device.open_ports)
                if on_device:
                    on_device(device)

    # 按 IP 数值排序，报告里好读
    result.devices.sort(key=lambda d: tuple(int(part) for part in d.ip.split(".")))
    result.elapsed = round(time.time() - started, 2)
    return result
