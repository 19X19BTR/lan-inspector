# examples

两种最小用法，脚本自己会切到仓库根目录，直接跑就行。产物都在 `examples/out/`（已 gitignore）。

## 1. 扫单个 IP

```bash
bash examples/scan-single-ip.sh                # 默认 127.0.0.1，本机安全试跑
bash examples/scan-single-ip.sh 192.168.1.50   # 换成你要查的设备
```

只探 22 / 445 / 5000 三个端口，结果写 `examples/out/single-ip.csv` 和 `single-ip.html`。

## 2. 扫一个网段

```bash
bash examples/scan-subnet.sh 192.168.1.0/24
```

默认端口组 `common`，输出 `examples/out/assets.csv`（Excel 可直接打开的资产台账）和 `examples/out/report.html`。

⚠ 只扫描你拥有或已获得授权的网络；不传网段时脚本会直接退出，不会默认扫你的局域网。
