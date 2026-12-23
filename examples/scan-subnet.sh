#!/usr/bin/env bash
# 最小用法 2：扫一个网段，产出资产台账 + 巡检报告。
#   bash examples/scan-subnet.sh 192.168.1.0/24
# ⚠ 只扫描你拥有或已获得授权的网络。
set -euo pipefail

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  echo "用法：bash examples/scan-subnet.sh <网段，如 192.168.1.0/24>" >&2
  echo "⚠ 只扫描你拥有或已获得授权的网络。" >&2
  exit 2
fi

cd "$(dirname "$0")/.."
mkdir -p examples/out

python3 -m lan_inspector "$TARGET" \
  --csv examples/out/assets.csv \
  --html examples/out/report.html
