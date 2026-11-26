"""命令行入口：

    python -m lan_inspector 192.168.1.0/24 --out assets.csv --html report.html
"""
from __future__ import annotations

import argparse
import sys

from .report import write_csv, write_html
from .scanner import scan_network
from .targets import TargetError, build_plan


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="lan_inspector",
        description="内网巡检：扫网段里有哪些设备、开了什么端口、该注意什么",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例：
  python -m lan_inspector 192.168.1.0/24
  python -m lan_inspector 192.168.1.10-50 --ports 22,80,445,9100
  python -m lan_inspector 10.0.0.0/24 --ports common --csv assets.csv --html report.html

只扫描你拥有或已获得授权的网络。""",
    )
    parser.add_argument("target", help="目标：CIDR(192.168.1.0/24) / 单 IP / 区间(192.168.1.10-50)")
    parser.add_argument("--ports", default="common",
                        help="端口：common（常用组，默认）/ 22,80,443 / 1-1024 / 混合")
    parser.add_argument("--timeout", type=float, default=0.5, help="单个端口超时秒数，默认 0.5")
    parser.add_argument("--workers", type=int, default=64, help="并发线程数，默认 64")
    parser.add_argument("--csv", help="资产台账 CSV 输出路径")
    parser.add_argument("--html", help="巡检报告 HTML 输出路径")
    parser.add_argument("--max-hosts", type=int, default=4096, help="最多扫多少台，默认 4096")
    parser.add_argument("--quiet", action="store_true", help="不打印每台设备，只给汇总")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        plan = build_plan(args.target, args.ports, args.max_hosts)
    except TargetError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"✗ 端口写法不对：{exc}", file=sys.stderr)
        return 1

    print(f"目标 {len(plan.targets)} 台 × {len(plan.ports)} 端口 = {plan.total_probes:,} 次探测")
    if plan.truncated:
        print(f"⚠ 目标超过 {args.max_hosts} 台，已截断（要扫全段请调大 --max-hosts）")
    print(f"开始扫描（并发 {args.workers}，超时 {args.timeout}s）……\n")

    def on_device(device):
        if not args.quiet:
            ports = device.port_text
            extra = f"　[{device.server}]" if device.server else ""
            print(f"  {device.ip:<16} {device.category:<18} {ports}{extra}")

    result = scan_network(plan.targets, plan.ports, timeout=args.timeout,
                          workers=args.workers, on_device=on_device)
    result.truncated = plan.truncated

    print(f"\n✓ 扫到 {result.device_count} 台设备，开放端口 {result.open_count} 个，"
          f"耗时 {result.elapsed}s")

    if result.devices:
        print("\n按设备类型汇总：")
        by_category: dict[str, list[str]] = {}
        for device in result.devices:
            by_category.setdefault(device.category, []).append(device.ip)
        for category, ips in sorted(by_category.items(), key=lambda kv: -len(kv[1])):
            print(f"  {category}（{len(ips)} 台）：{', '.join(ips[:6])}"
                  + ("……" if len(ips) > 6 else ""))

        print("\n重点关注：")
        risky = [d for d in result.devices
                 if any("密码" in tip or "明文" in tip or "裸奔" in tip or "白名单" in tip
                        for tip in (d.recommendations or []))]
        if risky:
            for device in risky[:5]:
                print(f"  · {device.ip}（{device.category}）：{device.recommendations[0]}")
        else:
            print("  · 没有明显高危项")

    if args.csv:
        path = write_csv(result, args.csv)
        print(f"\n✓ 资产台账：{path.resolve()}")
    if args.html:
        path = write_html(result, args.html, target_spec=args.target, port_count=len(plan.ports))
        print(f"✓ 巡检报告：{path.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
