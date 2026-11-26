"""端口与横幅 → 设备指纹。

只做「够用」的判断：靠开放端口组合 + HTTP 响应头里的 Server 字段，给出设备类型建议。
不追求 nmap 那种精度，目标是让巡检报告能一眼看出「这是台打印机 / 这是台 NVR」。
"""
from __future__ import annotations

from dataclasses import dataclass

# 端口 → (服务名, 设备类别)
PORT_SIGNATURES: dict[int, tuple[str, str]] = {
    22: ("SSH", "服务器/网络设备"),
    23: ("Telnet", "网络设备"),
    53: ("DNS", "网络设备"),
    80: ("HTTP", "Web 设备"),
    139: ("NetBIOS", "Windows/NAS"),
    443: ("HTTPS", "Web 设备"),
    445: ("SMB", "NAS/Windows 共享"),
    515: ("LPD 打印", "打印机"),
    554: ("RTSP", "监控摄像头"),
    631: ("IPP 打印", "打印机"),
    3000: ("开发服务", "服务器"),
    3306: ("MySQL", "服务器"),
    3389: ("远程桌面", "Windows 主机"),
    5000: ("群晖 DSM", "NAS"),
    5001: ("群晖 DSM HTTPS", "NAS"),
    5900: ("VNC", "服务器/主机"),
    6379: ("Redis", "服务器"),
    7000: ("NVR Web", "监控录像机"),
    8000: ("HTTP 备用", "Web 设备"),
    8080: ("HTTP 备用", "Web 设备"),
    8443: ("HTTPS 备用", "Web 设备"),
    8899: ("NVR 管理", "监控录像机"),
    9000: ("PHP-FPM", "服务器"),
    9100: ("RAW 打印", "打印机"),
    9101: ("RAW 打印", "打印机"),
    34567: ("DVR 管理", "监控录像机"),
    37777: ("大华 DVR", "监控录像机"),
}

# 组合规则：命中这些端口组合时，类别升级/覆盖（顺序即优先级）
COMBO_RULES: list[tuple[tuple[int, ...], str]] = [
    ((37777,), "监控录像机（大华）"),
    ((34567,), "监控录像机（DVR）"),
    ((9100, 631, 515), "打印机"),
    ((9100,), "打印机"),
    ((5000, 5001), "NAS（群晖）"),
    ((445, 139), "NAS / Windows 文件共享"),
    ((445,), "NAS / Windows 文件共享"),
    ((554,), "监控摄像头（IPC）"),
    ((7000, 8899), "监控录像机（NVR）"),
    ((3389,), "Windows 主机"),
    ((22, 80), "网络设备 / Linux 服务器"),
]

# HTTP Server 头关键字 → 类别
SERVER_HINTS: list[tuple[str, str]] = [
    ("synology", "NAS（群晖）"),
    ("dahua", "监控录像机（大华）"),
    ("hikvision", "监控录像机（海康）"),
    ("webcam", "监控摄像头（IPC）"),
    ("hp ", "打印机"),
    ("hewlett", "打印机"),
    ("epson", "打印机"),
    ("canon", "打印机"),
    ("brother", "打印机"),
    ("ricoh", "打印机"),
    ("printer", "打印机"),
    ("router", "路由器"),
    ("openwrt", "路由器（OpenWrt）"),
    ("nginx", "Linux 服务器"),
    ("apache", "Linux 服务器"),
    ("microsoft-iis", "Windows 主机"),
    ("airtunes", "macOS 主机（AirPlay 接收）"),
    ("airport", "Apple 网络设备"),
    ("lighttpd", "嵌入式设备"),
    ("upnp", "路由器 / 网关"),
]

PRINTER_PORTS = {515, 631, 9100, 9101}
CAMERA_PORTS = {554}
NVR_PORTS = {7000, 8899, 34567, 37777}


@dataclass
class Fingerprint:
    """一台设备的判断结果。"""

    ip: str
    open_ports: list[int]
    category: str = "未知设备"
    server: str = ""
    recommendations: list[str] | None = None

    @property
    def port_text(self) -> str:
        return ", ".join(str(p) for p in self.open_ports)


def guess_category(open_ports: list[int], server_header: str = "") -> str:
    """先看 HTTP 头（最准），再看端口组合，最后退回单端口类别。"""
    header = (server_header or "").lower()
    for keyword, category in SERVER_HINTS:
        if keyword in header:
            return category

    ports = set(open_ports)
    for combo, category in COMBO_RULES:
        if all(port in ports for port in combo):
            return category

    # 单端口兜底：取最有辨识度的那个端口
    for port in sorted(ports):
        signature = PORT_SIGNATURES.get(port)
        if signature:
            category = signature[1]
            if category not in {"Web 设备", "服务器"}:
                return category
    return "未知设备"


def should_probe_http(open_ports: list[int]) -> int | None:
    """有这些端口就抓一次 HTTP 头，返回要打的端口。"""
    for candidate in (80, 8080, 8000, 5000, 443, 8443, 5001, 7000, 8899):
        if candidate in open_ports:
            return candidate
    return None


def advise(category: str, open_ports: list[int]) -> list[str]:
    """按设备类型给出巡检该注意什么——这是报告里最有用的部分。"""
    ports = set(open_ports)
    tips: list[str] = []

    if category.startswith("打印机") or ports & PRINTER_PORTS:
        tips.append("打印机：确认驱动版本、固定 IP（别用 DHCP 自动获取）、纸盒与耗材状态")
        if 9100 in ports:
            tips.append("9100 端口暴露在办公网可被任意主机直接打印，建议加 IP 白名单")

    if category.startswith("监控") or ports & CAMERA_PORTS or ports & NVR_PORTS:
        tips.append("监控：检查 IPC/NVR 是否在录像、硬盘剩余空间、时间同步")
        tips.append("监控设备默认密码必须改，且不要直接暴露到公网")

    if ports & {445, 139}:
        tips.append("SMB 共享：确认共享目录权限，别把整个盘符放开")

    # 5000/5001 不只群晖：macOS 的 AirPlay 接收也用 5000，别给错建议
    if ports & {5000, 5001} and ("NAS" in category or "群晖" in category):
        tips.append("群晖 NAS：开启自动快照，检查备份任务是否成功")

    if 23 in ports or 21 in ports:
        tips.append("检测到 Telnet/FTP 这类明文协议，建议换成 SSH/SFTP")

    if 3389 in ports:
        tips.append("远程桌面：改端口 + 强密码 + 限制来源 IP，别裸奔")

    if 22 in ports:
        tips.append("SSH：禁用密码登录改用密钥，改默认端口能挡掉大部分爆破")

    if not tips:
        tips.append("没有明显风险项，保持定期巡检即可")

    return tips
