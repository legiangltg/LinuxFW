#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash install.sh)"
  exit 1
fi

ARCH="$(uname -m)"
BIN_SRC=""
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

case "$ARCH" in
  x86_64|amd64) BIN_SRC="$SCRIPT_DIR/linuxfw-linux-amd64" ;;
  aarch64|arm64) BIN_SRC="$SCRIPT_DIR/linuxfw-linux-arm64" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

if [ ! -f "$BIN_SRC" ] && [ -f "/tmp/linuxfw" ]; then
  BIN_SRC="/tmp/linuxfw"
fi
if [ ! -f "$BIN_SRC" ]; then
  echo "Missing linuxfw binary for $ARCH ($BIN_SRC)"
  exit 1
fi

# Ensure nftables is installed on Ubuntu/Debian/Oracle Linux
if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y nftables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nftables
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nftables
  else
    echo "Please install nftables first."
    exit 1
  fi
fi

mkdir -p /etc/linuxfw /var/log/linuxfw
install -m 0755 "$BIN_SRC" /usr/local/bin/linuxfw

# Oracle Linux / RHEL SELinux label fix so systemd can execute /usr/local/bin/linuxfw
if command -v chcon >/dev/null 2>&1 && [ -f /sys/fs/selinux/enforce ]; then
  chcon -t bin_t /usr/local/bin/linuxfw 2>/dev/null || true
fi

install -m 0644 "$SCRIPT_DIR/linuxfw.service" /etc/systemd/system/linuxfw.service
systemctl daemon-reload
systemctl enable linuxfw
systemctl restart linuxfw
echo "linuxfw installed and running ($(/usr/local/bin/linuxfw version))"
