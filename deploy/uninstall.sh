#!/usr/bin/env bash
set -euo pipefail

PURGE=0
IFACE="wg0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    --iface) IFACE="$2"; shift 2 ;;
    *) echo "usage: sudo bash uninstall.sh [--purge] [--iface wg0]" >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "uninstall.sh must run as root" >&2
  exit 1
fi

systemctl disable --now wirelite.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/wirelite.service /usr/local/bin/wirelite
systemctl daemon-reload

if [[ "${PURGE}" -eq 1 ]]; then
  systemctl disable --now "wg-quick@${IFACE}.service" >/dev/null 2>&1 || true
  rm -f "/etc/wireguard/${IFACE}.conf" /etc/sysctl.d/99-wirelite.conf
  rm -rf /etc/wirelite /var/lib/wirelite
  echo "WireLite removed, including config, data, and ${IFACE}."
else
  echo "WireLite service removed. Config and data were kept. Re-run with --purge to delete them."
fi
