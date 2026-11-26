"""目标与端口解析：支持 CIDR、单 IP、区间，端口支持常用组和区间写法。"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

# 中小企业/直播间常见的端口，扫这几个基本能摸清一个网段有什么设备
COMMON_PORTS = {
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    139: "netbios",
    443: "https",
    445: "smb",
    515: "lpd",
    554: "rtsp",
    631: "ipp",
    3000: "dev-server",
    3306: "mysql",
    3389: "rdp",
    5000: "synology-nas",
    5001: "synology-nas-https",
    5900: "vnc",
    6379: "redis",
    7000: "nvr-web",
    8000: "http-alt",
    8080: "http-alt",
    8443: "https-alt",
    8899: "nvr-alt",
    9000: "php-fastcgi",
    9100: "printer-raw",
    9101: "printer-raw-2",
    34567: "dvr",
    37777: "dahua-dvr",
}

# 巡检时最常打的端口（不带参数时的默认值）
DEFAULT_PORT_SPEC = "22,53,80,139,445,443,515,554,631,3389,5000,5001,7000,8000,8080,9100,9101,37777"

MAX_HOSTS = 4096   # 一次最多扫这么多台，防止手滑扫整个 /16


class TargetError(ValueError):
    """目标或端口写法不对。"""


@dataclass
class ScanPlan:
    """一次扫描要打哪些地址、哪些端口。"""

    targets: list[str]
    ports: list[int]
    truncated: bool = False

    @property
    def total_probes(self) -> int:
        return len(self.targets) * len(self.ports)


def parse_targets(spec: str, max_hosts: int = MAX_HOSTS) -> tuple[list[str], bool]:
    """解析目标，返回 (IP 列表, 是否被截断)。

    支持：
        192.168.1.0/24         CIDR
        192.168.1.10           单 IP
        192.168.1.10-50        区间（只写末段）
        192.168.1.10-192.168.1.50
    """
    text = (spec or "").strip()
    if not text:
        raise TargetError("目标不能为空，例如 192.168.1.0/24")

    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            hosts = [str(ip) for ip in network.hosts()]
            if not hosts:  # /32 的 hosts() 是空的，单独处理
                hosts = [str(network.network_address)]
        elif "-" in text:
            hosts = _parse_range(text)
        else:
            hosts = [str(ipaddress.ip_address(text))]
    except ValueError as exc:
        raise TargetError(f"目标写法不对：{spec!r}（{exc}）") from exc

    truncated = len(hosts) > max_hosts
    return hosts[:max_hosts], truncated


def _parse_range(text: str) -> list[str]:
    left, right = (part.strip() for part in text.split("-", 1))
    start = ipaddress.ip_address(left)
    if "." in right:
        end = ipaddress.ip_address(right)
    else:
        # 只写末段：192.168.1.10-50
        prefix = str(start).rsplit(".", 1)[0]
        end = ipaddress.ip_address(f"{prefix}.{right}")
    if int(end) < int(start):
        raise ValueError("区间结束地址小于开始地址")
    return [str(ipaddress.ip_address(addr)) for addr in range(int(start), int(end) + 1)]


def parse_ports(spec: str | None) -> list[int]:
    """解析端口，返回去重排序后的列表。

    支持：`common`（常用组）、`22,80,443`、`1-1024`、混合 `22,8000-8010,9100`
    """
    text = (spec or "").strip().lower()
    if not text or text == "common":
        return sorted({int(p) for p in DEFAULT_PORT_SPEC.split(",")})

    ports: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if part == "common":
            ports.update(int(p) for p in DEFAULT_PORT_SPEC.split(","))
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise TargetError(f"端口区间反了：{part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    if not ports:
        raise TargetError(f"没解析出任何端口：{spec!r}")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise TargetError(f"端口超出 1-65535：{sorted(bad)[:5]}")
    return sorted(ports)


def build_plan(target_spec: str, port_spec: str | None = None,
               max_hosts: int = MAX_HOSTS) -> ScanPlan:
    targets, truncated = parse_targets(target_spec, max_hosts)
    return ScanPlan(targets=targets, ports=parse_ports(port_spec), truncated=truncated)
