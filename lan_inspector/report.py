"""结果输出：CSV 资产台账 + HTML 巡检报告。"""
from __future__ import annotations

import csv
from datetime import datetime
from html import escape
from pathlib import Path

from .scanner import ScanResult


def write_csv(result: ScanResult, path: str | Path) -> Path:
    """写资产台账 CSV（Excel 能直接打开，带 BOM 防乱码）。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "设备类型", "开放端口", "服务指纹", "巡检建议"])
        for device in result.devices:
            writer.writerow([
                device.ip,
                device.category,
                device.port_text,
                device.server,
                "；".join(device.recommendations or []),
            ])
    return path


CSS = """
:root { --bg:#f6f7f9; --card:#fff; --line:#e5e7eb; --text:#111827; --muted:#6b7280; --accent:#2563eb; }
* { box-sizing:border-box; }
body { margin:0; padding:32px 20px 64px; background:var(--bg); color:var(--text);
       font:14px/1.65 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif; }
.wrap { max-width:1060px; margin:0 auto; }
h1 { font-size:23px; margin:0 0 6px; }
h2 { font-size:16px; margin:30px 0 12px; padding-left:10px; border-left:3px solid var(--accent); }
.sub { color:var(--muted); font-size:13px; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin:18px 0 8px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:13px 15px; }
.stat .label { color:var(--muted); font-size:12px; }
.stat .value { font-size:20px; font-weight:600; margin-top:3px; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line);
        border-radius:10px; overflow:hidden; font-size:13px; }
th, td { padding:9px 12px; text-align:left; border-bottom:1px solid var(--line); vertical-align:top; }
th { background:#f9fafb; color:var(--muted); font-weight:500; font-size:12px; }
tr:last-child td { border-bottom:none; }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
.tip { display:block; color:var(--muted); font-size:12px; margin-top:2px; }
.badge { display:inline-block; font-size:11px; padding:1px 7px; border-radius:999px;
         background:#eff6ff; color:var(--accent); }
footer { margin-top:36px; color:var(--muted); font-size:12px; text-align:center; }
"""


def write_html(result: ScanResult, path: str | Path, *, target_spec: str = "",
               port_count: int = 0) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows = []
    for device in result.devices:
        tips = "".join(f'<span class="tip">· {escape(tip)}</span>'
                       for tip in (device.recommendations or []))
        rows.append(
            f"<tr><td class=\"mono\">{escape(device.ip)}</td>"
            f"<td><span class=\"badge\">{escape(device.category)}</span></td>"
            f"<td class=\"mono\">{escape(device.port_text)}</td>"
            f"<td class=\"mono\">{escape(device.server) or '-'}</td>"
            f"<td>{tips}</td></tr>"
        )

    table = ("<table><tr><th>IP</th><th>设备类型</th><th>开放端口</th><th>服务指纹</th><th>巡检建议</th></tr>"
             + ("".join(rows) if rows else
                '<tr><td colspan="5" class="sub">没有扫到任何开放端口。</td></tr>') + "</table>")

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>内网巡检报告</title><style>{CSS}</style></head>
<body><div class="wrap">
<h1>内网巡检报告</h1>
<p class="sub">目标 {escape(target_spec) or '-'} · {port_count} 个端口 · 生成于 {now}</p>
<div class="stats">
  <div class="stat"><div class="label">存活设备</div><div class="value">{result.device_count}</div></div>
  <div class="stat"><div class="label">开放端口数</div><div class="value">{result.open_count}</div></div>
  <div class="stat"><div class="label">探测次数</div><div class="value">{result.probed:,}</div></div>
  <div class="stat"><div class="label">耗时</div><div class="value">{result.elapsed}s</div></div>
</div>
<h2>资产清单</h2>
{table}
<footer>lan-inspector · 只扫描你拥有或获得授权的网络</footer>
</div></body></html>
"""
    path.write_text(html, encoding="utf-8")
    return path
