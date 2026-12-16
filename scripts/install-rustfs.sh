#!/bin/bash
# Installs the RustFS HardlineOS pins (os/live/config/hooks/normal/0170-rustfs.hook.chroot)
# for tests: CI and development machines. Usage: scripts/install-rustfs.sh [dest]
set -euo pipefail

RUSTFS_VERSION=1.0.7
DEST=${1:-/usr/local/bin/rustfs}
case "$(uname -m)" in
  x86_64) a=x86_64 sum=c90a40ba8cdc1468c71029a4d65fdd13449720183d3a8e00bc61ab09fcd448a5 ;;
  aarch64) a=aarch64 sum=e2c6d45105dd05df2f35547fbebfacf40dfba6ec4f8c31b86e30934faea79e76 ;;
  *) echo "no pinned RustFS for $(uname -m)" >&2; exit 1 ;;
esac
file="rustfs-linux-${a}-musl-v${RUSTFS_VERSION}.zip"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$file" "https://github.com/rustfs/rustfs/releases/download/${RUSTFS_VERSION}/${file}"
echo "$sum  $tmp/$file" | sha256sum -c -
unzip -q -o -j "$tmp/$file" rustfs -d "$tmp"
install -D -m 0755 "$tmp/rustfs" "$DEST"
"$DEST" --version | head -1
