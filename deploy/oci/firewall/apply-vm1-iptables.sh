#!/usr/bin/env bash
set -euo pipefail

# VibeShield VM1 Docker-Aware Host Firewall (iptables DOCKER-USER backend)
# Official Docker docs: https://docs.docker.com/engine/network/firewall-iptables/
#
# Restricts Docker-published internal ports (MongoDB 27017, Redis 6379, Internal API 4001)
# arriving on the VCN interface so ONLY VM2_PRIVATE_IP can reach them.
# Host-level INPUT rules (SSH 22 and Caddy 80/443) are NOT modified here; manage them with
# UFW + OCI NSGs so SSH cannot be locked out by this script.

RULE_TAG="vibeshield-vm1-isolation"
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
  --dry-run        Print iptables commands without modifying the kernel firewall
  --remove         Remove only rules tagged "${RULE_TAG}" from DOCKER-USER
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

run_ipt() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] iptables %s\n' "$(printf '%q ' "$@")"
  else
    iptables "$@"
  fi
}

check_backend() {
  if command -v docker >/dev/null 2>&1; then
    local backend_info
    backend_info="$(docker info --format '{{json .FirewallBackend}}' 2>/dev/null || true)"
    if [[ "$backend_info" == *'"nftables"'* ]]; then
      echo "ERROR: Docker reports nftables firewall backend ($backend_info). Use apply-vm1-nftables.sh instead." >&2
      exit 1
    fi
  fi
}

remove_tagged_rules() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] remove existing DOCKER-USER rules tagged %q\n' "$RULE_TAG"
    return 0
  fi

  if ! iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    return 0
  fi

  # Delete matching tagged rules from highest line number down so indices stay valid.
  local line_nums
  line_nums="$(iptables -L DOCKER-USER --line-numbers -n | awk -v tag="$RULE_TAG" 'NR > 2 && index($0, tag) > 0 { print $1 }' | sort -rn)"
  local num
  for num in $line_nums; do
    iptables -D DOCKER-USER "$num"
  done
}

insert_port_guard() {
  local port="$1"
  # Insert DROP before RETURN at rule #1 so final top-to-bottom order is: RETURN (allow VM2) then DROP (deny others).
  run_ipt -I DOCKER-USER 1 -i "$PUBLIC_IFACE" -p tcp \
    -m conntrack --ctorigdst "$VM1_IP" --ctorigdstport "$port" --ctdir ORIGINAL \
    -m comment --comment "$RULE_TAG" -j DROP
  run_ipt -I DOCKER-USER 1 -i "$PUBLIC_IFACE" -s "$VM2_IP" -p tcp \
    -m conntrack --ctorigdst "$VM1_IP" --ctorigdstport "$port" --ctdir ORIGINAL \
    -m comment --comment "$RULE_TAG" -j RETURN
}

if [[ "$REMOVE" == "true" ]]; then
  if [[ "$DRY_RUN" != "true" && "${EUID}" -ne 0 ]]; then
    echo "ERROR: Must run as root (or pass --dry-run)." >&2
    exit 1
  fi
  remove_tagged_rules
  echo "Removed ${RULE_TAG} rules from DOCKER-USER."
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

if [[ "$DRY_RUN" != "true" ]]; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Must run as root (or pass --dry-run)." >&2
    exit 1
  fi
  if ! iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    echo "ERROR: iptables chain DOCKER-USER does not exist. Start Docker daemon first." >&2
    exit 1
  fi
fi

remove_tagged_rules

# Insert from bottom to top at index 1 so evaluation precedence precedes any trailing RETURN.
for port in "$INTERNAL_PORT" 6379 27017; do
  insert_port_guard "$port"
done

run_ipt -I DOCKER-USER 1 -m conntrack --ctstate RELATED,ESTABLISHED \
  -m comment --comment "$RULE_TAG" -j RETURN

# Ensure DOCKER-USER terminates with a default RETURN if none exists.
if [[ "$DRY_RUN" == "true" ]]; then
  printf '[dry-run] ensure trailing: iptables -A DOCKER-USER -j RETURN\n'
elif ! iptables -S DOCKER-USER | grep -qx -- '-A DOCKER-USER -j RETURN'; then
  iptables -A DOCKER-USER -j RETURN
fi

echo "Applied ${RULE_TAG} DOCKER-USER rules on ${PUBLIC_IFACE} (VM1=${VM1_IP}, allow VM2=${VM2_IP} -> ports 27017,6379,${INTERNAL_PORT})."
