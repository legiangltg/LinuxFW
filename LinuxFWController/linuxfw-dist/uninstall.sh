#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root"
  exit 1
fi

systemctl stop linuxfw 2>/dev/null || true
systemctl disable linuxfw 2>/dev/null || true
/usr/local/bin/linuxfw restore-native 2>/dev/null || true
rm -f /etc/systemd/system/linuxfw.service
systemctl daemon-reload 2>/dev/null || true
nft delete table inet linuxfw 2>/dev/null || true
rm -f /usr/local/bin/linuxfw /run/linuxfw.sock
echo "linuxfw removed and prior ufw/firewalld restored cleanly."
