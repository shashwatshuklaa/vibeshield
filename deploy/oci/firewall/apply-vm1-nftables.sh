#!/usr/bin/env bash
set -euo pipefail

# VibeShield VM1 Docker-Aware Host Firewall (nftables backend)
# Official Docker docs: https://docs.docker.com/engine/network/firewall-nftables/
#
# When Docker uses its native nftables firewall backend, DOCKER-USER does not exist.
# Instead of modifying Docker's own ip docker-bridges tables, this script manages
# an isolated inet table (`vibeshield_vm1_filter`) with hook forward priority
# `filter - 1` so it evaluates before Docker's bridge forwarding rules.
#
# Protected-port checks MUST execute BEFORE any general established/related return
# so unauthorized TCP sessions established before firewall load are dropped.
# Host-level input traffic (SSH 22 and Caddy 80/443) is untouched.

TABLE_NAME="vibeshield_vm1_filter"
EXPECTED_BACKEND="nftables"
PUBLIC_IFACE=""
VM1_IP=""
VM2_IP=""
INTERNAL_PORT="4001"
CONFIRM_BACKEND=""
OVERRIDE_BACKEND="false"
DRY_RUN="false"
REMOVE="false"

usage() {
  cat <<EOF
Usage: $0 --iface <nic> --vm1-ip <vm1_private_ip> --vm2-ip <vm2_private_ip> --confirm-backend nftables [--internal-port 4001] [--dry-run] [--override-backend] [--remove]

Options:
  --iface             Primary VM1 VCN network interface (e.g. ens3, enp0s6)
  --vm1-ip            VM1 private IPv4 address where Docker publishes 27017/6379/4001
  --vm2-ip            VM2 private IPv4 address allowed to reach 27017/6379/4001
  --internal-port     Internal worker acquisition port (default: 4001)
  --confirm-backend   Explicitly confirm target Docker backend ("nftables"; required for live apply)
  --dry-run           Print rendered nftables policy without loading it
  --override-backend  Allow --dry-run inspection even when Docker daemon backend cannot be detected
  --remove            Delete only table inet ${TABLE_NAME}
EOF
}

is_ipv4() {
  local ip="$1"
  local regex='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
  if [[ ! "$ip" =~ $regex ]]; then
    return 1
  fi
  local octet
  for octet in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    if [[ "$octet" =~ ^0[0-9]+$ ]] || (( 10#$octet > 255 )); then
      return 1
    fi
  done
  return 0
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
    --confirm-backend)
      CONFIRM_BACKEND="${2:-}"
      shift 2
      ;;
    --override-backend)
      OVERRIDE_BACKEND="true"
      shift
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

detect_docker_backend() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "unavailable:docker-cli-missing"
    return 1
  fi
  local driver=""
  if ! driver="$(docker info --format '{{.FirewallBackend.Driver}}' 2>/dev/null)"; then
    echo "unavailable:docker-info-failed"
    return 1
  fi
  driver="${driver//$'\r'/}"
  driver="${driver//$'\n'/}"
  if [[ -z "$driver" || "$driver" == "<no value>" || "$driver" == "null" ]]; then
    echo "unknown:empty-driver"
    return 1
  fi
  printf '%s' "$driver"
  return 0
}

verify_backend() {
  if [[ "$OVERRIDE_BACKEND" == "true" && "$DRY_RUN" != "true" ]]; then
    echo "ERROR: --override-backend is permitted only with --dry-run inspection; live apply must fail closed when Docker backend != ${EXPECTED_BACKEND}." >&2
    exit 2
  fi

  local detected=""
  local detect_ok="true"
  if ! detected="$(detect_docker_backend)"; then
    detect_ok="false"
  fi

  if [[ "$OVERRIDE_BACKEND" == "true" ]]; then
    echo "[backend] EXPLICIT OVERRIDE (--override-backend): bypassed live Docker backend verification for --dry-run preview (probe result: ${detected})."
    return 0
  fi

  if [[ "$detect_ok" != "true" ]]; then
    echo "ERROR: Cannot determine Docker firewall backend (${detected}). Refusing to proceed (fail-closed)." >&2
    exit 1
  fi

  if [[ "$detected" != "$EXPECTED_BACKEND" ]]; then
    echo "ERROR: Docker reports FirewallBackend.Driver='${detected}', expected '${EXPECTED_BACKEND}'. Note: iptables-nft compatibility wrappers still use Docker driver 'iptables'; use apply-vm1-iptables.sh instead." >&2
    exit 1
  fi

  echo "[backend] Detected Docker FirewallBackend.Driver='${detected}' (verified compatible with apply-vm1-nftables.sh)."

  if [[ "$DRY_RUN" != "true" && "$CONFIRM_BACKEND" != "$EXPECTED_BACKEND" ]]; then
    echo "ERROR: Live firewall modification requires explicit --confirm-backend ${EXPECTED_BACKEND} confirmation." >&2
    exit 2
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
  if ! command -v nft >/dev/null 2>&1; then
    echo "ERROR: nft command not found." >&2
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
  echo "ERROR: --vm1-ip and --vm2-ip must be valid IPv4 addresses (0-255 per octet, no leading zeroes)." >&2
  exit 2
fi

if [[ "$VM1_IP" == "$VM2_IP" ]]; then
  echo "ERROR: --vm1-ip and --vm2-ip must be distinct IPv4 addresses." >&2
  exit 2
fi

if [[ ! "$INTERNAL_PORT" =~ ^[1-9][0-9]*$ ]] || (( INTERNAL_PORT < 1 || INTERNAL_PORT > 65535 )); then
  echo "ERROR: --internal-port must be a valid TCP port (1-65535)." >&2
  exit 2
fi

if [[ -n "$CONFIRM_BACKEND" && "$CONFIRM_BACKEND" != "$EXPECTED_BACKEND" ]]; then
  echo "ERROR: --confirm-backend must be '${EXPECTED_BACKEND}' for apply-vm1-nftables.sh (got '${CONFIRM_BACKEND}')." >&2
  exit 2
fi

verify_backend

port_set="27017, 6379"
if [[ "$INTERNAL_PORT" != "27017" && "$INTERNAL_PORT" != "6379" ]]; then
  port_set="${port_set}, ${INTERNAL_PORT}"
fi

# Evaluation order in chain forward (runs before Docker forward hooks via priority filter - 1):
#   1) Allow VM2 -> VM1:{27017,6379,INTERNAL_PORT} (ct direction original) -> return
#   2) Drop ALL OTHER sources -> VM1:{27017,6379,INTERNAL_PORT} (ct direction original, including pre-existing ESTABLISHED!) -> drop
#   3) General established,related -> return (legitimate responses & unrelated Docker flows)
NFT_POLICY="$(cat <<EOF
table inet ${TABLE_NAME}
flush table inet ${TABLE_NAME}
table inet ${TABLE_NAME} {
  chain forward {
    type filter hook forward priority filter - 1; policy accept;
    iifname "${PUBLIC_IFACE}" meta l4proto tcp ct direction original ct original ip daddr ${VM1_IP} ct original proto-dst { ${port_set} } ip saddr ${VM2_IP} counter return
    iifname "${PUBLIC_IFACE}" meta l4proto tcp ct direction original ct original ip daddr ${VM1_IP} ct original proto-dst { ${port_set} } counter drop
    ct state established,related return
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

if ! command -v nft >/dev/null 2>&1; then
  echo "ERROR: nft command not found." >&2
  exit 1
fi

printf '%s\n' "$NFT_POLICY" | nft -f -
echo "Applied inet ${TABLE_NAME} forward guard on ${PUBLIC_IFACE} (VM1=${VM1_IP}, allow VM2=${VM2_IP} -> ports 27017,6379,${INTERNAL_PORT})."
