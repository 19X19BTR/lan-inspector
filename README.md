# 内网巡检 / 资产台账

[![CI](https://github.com/19X19BTR/lan-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/19X19BTR/lan-inspector/actions/workflows/ci.yml) [![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/downloads/) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

直播间的打印机又连不上了、监控半夜掉线、办公网有人抢 IP——现场排查最费时间的不是修，是**先搞清楚这个网段里到底有什么设备**。

这个工具 30 秒扫完一个 /24：谁在线、开了哪些端口、大概是打印机还是 NVR、该注意什么，输出一份 Excel 能直接打开的资产台账和一份 HTML 报告。

## 效果（这是真扫我本机的输出）

```bash
$ python -m lan_inspector 127.0.0.1 --ports 22,445,5000
目标 1 台 × 3 端口 = 3 次探测
开始扫描（并发 64，超时 0.5s）……

  127.0.0.1        macOS 主机（AirPlay 接收）  22, 445, 5000　[AirTunes/960.13.25]

✓ 扫到 1 台设备，开放端口 3 个，耗时 0.01s

按设备类型汇总：
  macOS 主机（AirPlay 接收）（1 台）：127.0.0.1

重点关注：
  · 127.0.0.1（macOS 主机（AirPlay 接收））：SMB 共享：确认共享目录权限，别把整个盘符放开
```

> 顺带说个真实教训：一开始我把 5000 端口硬编码成「群晖 NAS」，结果扫本机时发现 macOS 的 AirPlay 接收也用 5000。**所以判断顺序是「先看 HTTP Server 头，再看端口组合」**——头里的 `AirTunes` 直接推翻了端口的猜测。这条规则就是被真实设备打出来的。

## 它判断什么

| 端口组合 | 判断结果 |
|---|---|
| 9100 / 631 / 515 | 打印机 |
| 554 | 监控摄像头（IPC） |
| 37777 | 监控录像机（大华） |
| 7000 + 8899 / 34567 | 监控录像机（NVR/DVR） |
| 5000 + 5001 | NAS（群晖） |
| 445 / 139 | NAS 或 Windows 文件共享 |
| 3389 | Windows 主机 |
| 22 + 80 | 网络设备 / Linux 服务器 |

HTTP 响应头里的关键字优先于端口（`Synology` / `Hikvision` / `Dahua` / `HP` / `Epson` / `OpenWrt` / `AirTunes` / `nginx` / `IIS` 等）。

## 会给你什么建议

不是只列端口，而是按设备类型给巡检动作：

- **打印机**：驱动版本、固定 IP（别用 DHCP）、耗材状态；9100 暴露在办公网可被任意主机直接打印，建议加 IP 白名单
- **监控**：录像是否在跑、硬盘剩余、时间同步；默认密码必须改，不要直接暴露公网
- **NAS**：自动快照、备份任务是否成功
- **Windows**：远程桌面改端口 + 强密码 + 限制来源 IP
- **任何设备**：扫到 Telnet/FTP 会提醒你换 SSH/SFTP

## 安装

零第三方依赖，Python 3.9+：

```bash
git clone https://github.com/19X19BTR/lan-inspector.git
cd lan-inspector
python -m lan_inspector 192.168.1.0/24 --csv assets.csv --html report.html
```

也可以装成命令：

```bash
pip install -e .
lan-inspector 192.168.1.0/24
```

## 用法

```bash
# 扫一个网段，输出台账和报告
python -m lan_inspector 192.168.1.0/24 --csv assets.csv --html report.html

# 只扫打印机和 NAS 相关端口
python -m lan_inspector 192.168.1.0/24 --ports 445,631,9100,9101

# 单 IP 精查
python -m lan_inspector 192.168.1.50 --ports 1-1024

# IP 区间
python -m lan_inspector 192.168.1.100-150 --timeout 0.3 --workers 128
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `target` | 必填 | `192.168.1.0/24` / 单 IP / `192.168.1.10-50` |
| `--ports` | `common` | 常用组，或 `22,80,443`、`1-1024`、混合写法 |
| `--timeout` | 0.5 | 单端口超时（秒），内网可降到 0.2 |
| `--workers` | 64 | 并发线程数 |
| `--csv` | 无 | 资产台账输出路径 |
| `--html` | 无 | 巡检报告输出路径 |
| `--max-hosts` | 4096 | 最多扫多少台，防手滑扫整个 /16 |

## 最小示例

[`examples/`](examples/) 里有两个可直接跑的脚本：

```bash
bash examples/scan-single-ip.sh                # 单 IP 精查，默认 127.0.0.1 本机试跑
bash examples/scan-subnet.sh 192.168.1.0/24    # 扫网段，换你有权扫描的网段
```

产物写在 `examples/out/`（已 gitignore）。

## 为什么用 TCP connect 而不是 SYN 扫描

SYN 扫描（nmap 的 `-sS`）更快更隐蔽，但要 **root 权限 + raw socket**。运维现场往往拿不到 root，或者就是用自己的笔记本临时排查；TCP connect 全平台能用、不需要特权，内网几十台机器的量级完全够。

代价是：更慢、更容易被日志记录。对内网巡检来说这不是问题。

## 测试

```bash
python -m unittest discover -s tests -t .
```

41 个用例，零依赖，**不扫外网**：

- **目标解析（8）**：CIDR / 单 IP / 末段区间 / 完整区间 / 超量截断 / 空值 / 非法 / 反向区间
- **端口解析（7）**：常用组 / 列表 / 区间 / 混合去重 / common 混写 / 反向区间 / 越界
- **指纹（11）**：打印机、摄像头、大华、群晖、SMB、RDP、Server 头优先、未知设备、HTTP 探测端口选择
- **建议（5）**：打印机、监控、明文协议、非 NAS 不误报群晖、兜底
- **扫描（9）**：用本机临时监听端口做真实探测——开着的能探到、关着的探不到、全关返回 None、抓头失败不抛异常
- **输出（4）**：CSV 内容、空结果只有表头、HTML 含设备与建议、HTML 转义

## 已知限制

- 只做 TCP，不扫 UDP（SNMP/LLDP 这些能识别交换机型号，但需要额外处理）
- 不做操作系统指纹（nmap `-O` 那种），判断靠端口 + HTTP 头
- 不做端口服务版本探测，够用就停
- 不处理跨网段/路由，只扫你直接能连到的地址

## ⚠️ 使用边界

**只扫描你自己拥有的，或明确获得授权的网络。** 扫别人的网段在多数地区是违法的，公司内网也建议先知会一声。

## License

MIT
