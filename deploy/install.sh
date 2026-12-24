#!/usr/bin/env bash
set -euo pipefail

PREFIX_BIN="/usr/local/bin/wirelite"
CONFIG_DIR="/etc/wirelite"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
DATA_DIR="/var/lib/wirelite"
SERVICE_FILE="/etc/systemd/system/wirelite.service"
WG_DIR="/etc/wireguard"
IFACE="wg0"
LISTEN_PORT="51820"
HTTP_PORT="8080"
NETWORK="10.8.0.0/24"
SERVER_ADDRESS="10.8.0.1"
ENDPOINT=""
BINARY=""

usage() {
  cat <<'EOF'
Usage: sudo bash install.sh [options]

Upload this directory to the server, then run the command above.
After installation the management UI is available at http://<public-ip>:8080

Options:
  --binary PATH       Prebuilt Linux wirelite binary
  --endpoint HOST     Public IP or domain written into client configs
  --iface NAME        WireGuard interface name (default: wg0)
  --port PORT         WireGuard UDP listen port (default: 51820)
  --http-port PORT    Management UI TCP port (default: 8080)
  --network CIDR      VPN network (default: 10.8.0.0/24)
  --server-address IP Server VPN address (default: 10.8.0.1)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --endpoint) ENDPOINT="$2"; shift 2 ;;
    --iface) IFACE="$2"; shift 2 ;;
    --port) LISTEN_PORT="$2"; shift 2 ;;
    --http-port) HTTP_PORT="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --server-address) SERVER_ADDRESS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "install.sh must run as root" >&2
  exit 1
fi

if [[ ! -f /etc/os-release ]]; then
  echo "unsupported system: missing /etc/os-release" >&2
  exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
if [[ "${ID:-}" != "ubuntu" ]]; then
  echo "this installer targets Ubuntu 22.04 / 24.04" >&2
  exit 1
fi
case "${VERSION_ID:-}" in
  22.04|24.04) ;;
  *) echo "warning: tested on Ubuntu 22.04 / 24.04, current version is ${VERSION_ID:-unknown}" ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

detect_public_ip() {
  local token ip
  token="$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" --max-time 2 || true)"
  if [[ -n "${token}" ]]; then
    ip="$(curl -fsS -H "X-aws-ec2-metadata-token: ${token}" --max-time 2 http://169.254.169.254/latest/meta-data/public-ipv4 || true)"
    if [[ -n "${ip}" ]]; then
      echo "${ip}"
      return
    fi
  fi
  ip="$(curl -4 -fsS --max-time 5 https://ifconfig.me || true)"
  if [[ -n "${ip}" ]]; then
    echo "${ip}"
    return
  fi
  hostname -I 2>/dev/null | awk '{print $1}'
}

detect_endpoint() {
  if [[ -n "${ENDPOINT}" ]]; then
    return
  fi
  ENDPOINT="$(detect_public_ip)"
  if [[ -z "${ENDPOINT}" ]]; then
    echo "unable to detect public endpoint, pass --endpoint" >&2
    exit 1
  fi
}

detect_wan() {
  ip -4 route show default | awk '{print $5; exit}'
}

install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y wireguard iptables curl ca-certificates openssl iproute2
}

resolve_binary() {
  if [[ -n "${BINARY}" ]]; then
    if [[ ! -f "${BINARY}" ]]; then
      echo "binary not found: ${BINARY}" >&2
      exit 1
    fi
    return
  fi
  if [[ -f "${SCRIPT_DIR}/wirelite" ]]; then
    BINARY="${SCRIPT_DIR}/wirelite"
    return
  fi
  echo "no wirelite binary found in ${SCRIPT_DIR}" >&2
  exit 1
}

read_config_value() {
  local key="$1"
  awk -v key="${key}" '$1 == key {print $2; exit}' "${CONFIG_FILE}"
}

write_config() {
  mkdir -p "${CONFIG_DIR}" "${DATA_DIR}/backups"
  if [[ -f "${CONFIG_FILE}" ]]; then
    ADMIN_PASSWORD="$(read_config_value password:)"
    local current_host
    current_host="$(read_config_value host:)"
    if [[ "${current_host}" == "127.0.0.1" || "${current_host}" == "localhost" ]]; then
      sed -i 's/^[[:space:]]*host:.*/  host: 0.0.0.0/' "${CONFIG_FILE}"
      echo "updated ${CONFIG_FILE} host to 0.0.0.0 for public access"
    else
      echo "keeping existing ${CONFIG_FILE}"
    fi
    chmod 600 "${CONFIG_FILE}"
    return
  fi

  local password
  password="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
  cat > "${CONFIG_FILE}" <<EOF
# WireLite production configuration. Management UI listens on all interfaces.
server:
  host: 0.0.0.0
  port: ${HTTP_PORT}
database:
  path: ${DATA_DIR}/wirelite.db
log:
  level: info
admin:
  password: ${password}
wireguard:
  interface: ${IFACE}
  listen_port: ${LISTEN_PORT}
  network: ${NETWORK}
  server_address: ${SERVER_ADDRESS}
  endpoint: ${ENDPOINT}
  dns: 1.1.1.1
  allowed_ips: 0.0.0.0/0
  persistent_keepalive: 25
backup:
  dir: ${DATA_DIR}/backups
EOF
  chmod 600 "${CONFIG_FILE}"
  chmod 700 "${CONFIG_DIR}" "${DATA_DIR}"
  ADMIN_PASSWORD="${password}"
}

ensure_forwarding() {
  cat > /etc/sysctl.d/99-wirelite.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
  sysctl -p /etc/sysctl.d/99-wirelite.conf >/dev/null
}

open_firewall() {
  local http_port listen_port
  http_port="$(read_config_value port:)"
  listen_port="$(awk '/^[[:space:]]*listen_port:/ {print $2; exit}' "${CONFIG_FILE}")"
  http_port="${http_port:-${HTTP_PORT}}"
  listen_port="${listen_port:-${LISTEN_PORT}}"

  if need_cmd ufw && ufw status | grep -qi "Status: active"; then
    ufw allow "${http_port}/tcp"
    ufw allow "${listen_port}/udp"
  fi

  iptables -C INPUT -p tcp --dport "${http_port}" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "${http_port}" -j ACCEPT
  iptables -C INPUT -p udp --dport "${listen_port}" -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport "${listen_port}" -j ACCEPT
}

ensure_wireguard() {
  mkdir -p "${WG_DIR}"
  chmod 700 "${WG_DIR}"
  local conf="${WG_DIR}/${IFACE}.conf"
  local wan
  wan="$(detect_wan)"
  if [[ -z "${wan}" ]]; then
    echo "unable to detect default route interface" >&2
    exit 1
  fi

  if [[ ! -f "${conf}" ]]; then
    local private_key prefix
    private_key="$(wg genkey)"
    prefix="${NETWORK##*/}"
    cat > "${conf}" <<EOF
[Interface]
Address = ${SERVER_ADDRESS}/${prefix}
ListenPort = ${LISTEN_PORT}
PrivateKey = ${private_key}
PostUp = iptables -t nat -A POSTROUTING -s ${NETWORK} -o ${wan} -j MASQUERADE; iptables -A FORWARD -i ${IFACE} -j ACCEPT; iptables -A FORWARD -o ${IFACE} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s ${NETWORK} -o ${wan} -j MASQUERADE; iptables -D FORWARD -i ${IFACE} -j ACCEPT; iptables -D FORWARD -o ${IFACE} -j ACCEPT
EOF
    chmod 600 "${conf}"
  fi

  systemctl enable "wg-quick@${IFACE}.service"
  systemctl restart "wg-quick@${IFACE}.service"
}

install_service() {
  install -m 755 "${BINARY}" "${PREFIX_BIN}"
  sed "s/wg-quick@wg0/wg-quick@${IFACE}/g" "${SCRIPT_DIR}/wirelite.service" > "${SERVICE_FILE}"
  chmod 644 "${SERVICE_FILE}"
  systemctl daemon-reload
  systemctl enable wirelite.service
  systemctl restart wirelite.service
}

verify_install() {
  local http_port
  http_port="$(read_config_value port:)"
  http_port="${http_port:-${HTTP_PORT}}"
  sleep 1
  curl -fsS "http://127.0.0.1:${http_port}/api/health" >/dev/null
  systemctl is-active --quiet wirelite.service
  systemctl is-active --quiet "wg-quick@${IFACE}.service"
}

print_summary() {
  local http_port public_ip
  http_port="$(read_config_value port:)"
  http_port="${http_port:-${HTTP_PORT}}"
  public_ip="${ENDPOINT}"
  cat <<EOF

WireLite installed and ready.

Management UI:
  http://${public_ip}:${http_port}
  http://127.0.0.1:${http_port}

Admin password:
  ${ADMIN_PASSWORD}

If the public URL does not open, allow these ports in the cloud security group:
  TCP ${http_port}
  UDP ${LISTEN_PORT}

Config:
  ${CONFIG_FILE}

Service:
  systemctl status wirelite
EOF
}

install_packages
detect_endpoint
resolve_binary
write_config
ensure_forwarding
ensure_wireguard
open_firewall
install_service
verify_install
print_summary
