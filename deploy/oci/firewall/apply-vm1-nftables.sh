#!/usr/bin/env bash
set -euo pipefail

# VibeShield VM1 Docker-Aware Host Firewall (nftables backend)
# Official Docker docs: https://docs.docker.com/engine/network/firewall-nftables/
#
# When Docker uses its nftables firewall backend, DOCKER-USER does not exist.
# Instead of modifying Docker's own ip docker-bridges table, this script manages
# an isolated inet table (`vibeshield_vm1_filter`) with hook forward priority
# `filter - 1` so it evaluates before Docker's bridge forwarding rules.
# Host-level input traffic (SSH 22 and Caddy 80/443) is untouched.

TABLE_NAME="vibeshield_vm1_filter"
PUBLIC_IFACE=""
VM1_IP=""
VM2_IP=""
INTERNAL_PORT="4001"
DRY_RUN="false"
REMOVE="false"

usage() {
  cat <<EOF
Usage: $0 --iface <nic> --vm1-ip <vm1_private_ip> --vm2-ip <vm2_private_ip> [--internal-port 4001] [--dry-run] [--remove]

Options:
  --iface          Primary VM1 VCN network interface (e.g. ens3, enp0s6)
  --vm1-ip         VM1 private IPv4 address where Docker publishes 27017/6379/4001
  --vm2-ip         VM2 private IPv4 address allowed to reach 27017/6379/4001
  --internal-port  Internal worker acquisition port (default: 4001)
  --dry-run        Print rendered nftables policy without loading it
  --remove         Delete only table inet ${TABLE_NAME}
EOF
}

is_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

is_iface() {
  [[ "$1" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface)
      PUBLIC_IFACE="${2:-}"
      shift 2
      ;;
    --vm1-ip)
      VM1_IP="${2:-}"
      shift 2
      ;;
    --vm2-ip)
      VM2_IP="${2:-}"
      shift 2
      ;;
    --internal-port)
      INTERNAL_PORT="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --remove)
      REMOVE="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

check_backend() {
  if command -v docker >/dev/null 2>&1; then
    local backend_info
    backend_info="$(docker info --format '{{json .FirewallBackend}}' 2>/dev/null || true)"
    if [[ -n "$backend_info" && "$backend_info" != *'"nftables"'* ]]; then
      echo "ERROR: Docker reports non-nftables firewall backend ($backend_info). Use apply-vm1-iptables.sh instead." >&2
      exit 1
    fi
  fi
}

if [[ "$REMOVE" == "true" ]]; then
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] nft delete table inet ${TABLE_NAME}"
    exit 0
  fi
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Must run as root (or pass --dry-run)." >&2
    exit 1
  fi
  nft delete table inet "$TABLE_NAME" 2>/dev/null || true
  echo "Removed inet ${TABLE_NAME} table."
  exit 0
fi

if [[ -z "$PUBLIC_IFACE" || -z "$VM1_IP" || -z "$VM2_IP" ]]; then
  echo "ERROR: --iface, --vm1-ip, and --vm2-ip are required." >&2
  usage >&2
  exit 2
fi

if ! is_iface "$PUBLIC_IFACE"; then
  echo "ERROR: --iface must be a valid Linux interface name (1-15 chars, [a-zA-Z0-9_.:-])." >&2
  exit 2
fi

if ! is_ipv4 "$VM1_IP" || ! is_ipv4 "$VM2_IP"; then
  echo "ERROR: --vm1-ip and --vm2-ip must be valid IPv4 addresses." >&2
  exit 2
fi

if [[ ! "$INTERNAL_PORT" =~ ^[0-9]+$ ]] || (( INTERNAL_PORT < 1 || INTERNAL_PORT > 65535 )); then
  echo "ERROR: --internal-port must be a valid TCP port (1-65535)." >&2
  exit 2
fi

check_backend

NFT_POLICY="$(cat <<EOF
table inet ${TABLE_NAME}
flush table inet ${TABLE_NAME}
table inet ${TABLE_NAME} {
  chain forward {
    type filter hook forward priority filter - 1; policy accept;
    ct state established,related return
    iifname "${PUBLIC_IFACE}" meta l4proto tcp ct direction original ct original ip daddr ${VM1_IP} ct original proto-dst { 27017, 6379, ${INTERNAL_PORT} } ip saddr != ${VM2_IP} counter drop
  }
}
EOF
)"

if [[ "$DRY_RUN" == "true" ]]; then
  printf '%s\n' "$NFT_POLICY"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Must run as root (or pass --dry-run)." >&2
  exit 1
fi

printf '%s\n' "$NFT_POLICY" | nft -f -
echo "Applied inet ${TABLE_NAME} forward guard on ${PUBLIC_IFACE} (VM1=${VM1_IP}, allow VM2=${VM2_IP} -> ports 27017,6379,${INTERNAL_PORT})."
