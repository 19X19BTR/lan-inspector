#!/usr/bin/env bash
# 最小用法 1：精查单台设备。
# 默认扫本机回环地址，不会碰别的机器；换目标：
#   bash examples/scan-single-ip.sh 192.168.1.50
set -euo pipefail

cd "$(dirname "$0")/.."
TARGET="${1:-127.0.0.1}"

mkdir -p examples/out

python3 -m lan_inspector "$TARGET" \
  --ports 22,445,5000 \
  --csv examples/out/single-ip.csv \
  --html examples/out/single-ip.html
