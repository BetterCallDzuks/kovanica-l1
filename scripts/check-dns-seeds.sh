#!/usr/bin/env bash
#
# scripts/check-dns-seeds.sh
#
# Automated DNS Seed Audit & Reachability Probe for Kovanica Networks.
# Verifies DNS-only (grey-cloud) resolution, absence of Cloudflare HTTP proxying,
# and TCP port 8000 P2P reachability according to docs/SEED-DNS-AUDIT.md.
#
# Usage:
#   ./scripts/check-dns-seeds.sh [options]
#
# Options:
#   -n, --network <NET>     Target network: 'testnet' (default) or 'mainnet'
#   -s, --seeds <HOSTS>     Comma-separated list of hostnames to override defaults
#   -p, --port <PORT>       P2P port to probe (default: 8000)
#   -t, --timeout <SECS>    TCP connect timeout in seconds (default: 5)
#   -m, --min-healthy <N>   Minimum healthy seed IPs required to exit 0 (default: 2)
#   --json                  Output results in JSON format
#   -v, --verbose           Verbose output
#   -h, --help              Show this help message
#
set -euo pipefail

NETWORK="testnet"
PORT="8000"
TIMEOUT="5"
MIN_HEALTHY="2"
JSON_OUTPUT=0
VERBOSE=0
CUSTOM_SEEDS=""

# One canonical bootstrap name per network. Each name is expected to carry one
# A record per seed host, so the resolver returns every seed IP.
TESTNET_DEFAULT_SEEDS=(
  "testnet.kovanica.online"
)

MAINNET_DEFAULT_SEEDS=(
  "mainnet.kovanica.online"
)

usage() {
  cat <<EOF
Kovanica DNS Seed Audit Tool

Usage: $(basename "$0") [options]

Options:
  -n, --network <NET>     Network preset: 'testnet' (default) or 'mainnet'
  -s, --seeds <HOSTS>     Comma-separated hostnames (e.g. testnet.kovanica.online)
  -p, --port <PORT>       TCP P2P port to check (default: 8000)
  -t, --timeout <SECS>    Connection timeout in seconds (default: 5)
  -m, --min-healthy <N>   Minimum healthy seed IPs required to exit 0 (default: 2)
  --json                  Output results as structured JSON
  -v, --verbose           Print verbose diagnostic logs
  -h, --help              Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -n|--network)
      NETWORK="${2:?--network requires value}"; shift 2 ;;
    -s|--seeds)
      CUSTOM_SEEDS="${2:?--seeds requires value}"; shift 2 ;;
    -p|--port)
      PORT="${2:?--port requires value}"; shift 2 ;;
    -t|--timeout)
      TIMEOUT="${2:?--timeout requires value}"; shift 2 ;;
    -m|--min-healthy)
      MIN_HEALTHY="${2:?--min-healthy requires value}"; shift 2 ;;
    --json)
      JSON_OUTPUT=1; shift ;;
    -v|--verbose)
      VERBOSE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if ! [[ "$MIN_HEALTHY" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --min-healthy must be a non-negative integer" >&2
  exit 2
fi
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "ERROR: --port must be an integer in 1..65535" >&2
  exit 2
fi

# Known Cloudflare IPv4 CIDR blocks (P2P cannot route through Cloudflare proxy)
CF_CIDRS=(
  "173.245.48.0/20"
  "103.21.244.0/22"
  "103.22.200.0/22"
  "103.31.4.0/22"
  "141.101.64.0/18"
  "108.162.192.0/18"
  "190.93.240.0/20"
  "188.114.96.0/20"
  "197.234.240.0/22"
  "198.41.128.0/17"
  "162.158.0.0/15"
  "104.16.0.0/13"
  "104.24.0.0/14"
  "172.64.0.0/13"
  "131.0.72.0/22"
)

# Convert IP to integer
ip_to_int() {
  local a b c d
  IFS=. read -r a b c d <<< "$1"
  echo "$(( (a << 24) + (b << 16) + (c << 8) + d ))"
}

is_cloudflare_ip() {
  local ip="$1"
  local ip_int
  if ! ip_int=$(ip_to_int "$ip" 2>/dev/null); then
    return 1
  fi

  for cidr in "${CF_CIDRS[@]}"; do
    local net_addr="${cidr%%/*}"
    local prefix="${cidr##*/}"
    local net_int
    net_int=$(ip_to_int "$net_addr")
    local mask=$(( 0xFFFFFFFF << (32 - prefix) & 0xFFFFFFFF ))
    if (( (ip_int & mask) == (net_int & mask) )); then
      return 0
    fi
  done
  return 1
}

# Determine seed list
SEEDS=()
if [[ -n "$CUSTOM_SEEDS" ]]; then
  IFS=',' read -ra SEEDS <<< "$CUSTOM_SEEDS"
elif [[ "$NETWORK" == "mainnet" ]]; then
  SEEDS=("${MAINNET_DEFAULT_SEEDS[@]}")
else
  SEEDS=("${TESTNET_DEFAULT_SEEDS[@]}")
fi

TOTAL_SEEDS=${#SEEDS[@]}
TOTAL_IPS=0
HEALTHY_IPS=0
HEALTHY_HOSTS=0
DNS_FAIL_COUNT=0
CF_PROXY_COUNT=0
TCP_FAIL_COUNT=0

RESULTS_JSON=()

if [[ "$JSON_OUTPUT" -eq 0 ]]; then
  echo "======================================================================"
  echo "KOVANICA SEED DNS AUDIT & CONNECTIVITY PROBE"
  echo "======================================================================"
  echo "Network:    $NETWORK"
  echo "P2P Port:   $PORT"
  echo "Timeout:    ${TIMEOUT}s"
  echo "Min healthy IPs: $MIN_HEALTHY"
  echo "Seeds:      ${SEEDS[*]}"
  echo "======================================================================"
fi

for seed in "${SEEDS[@]}"; do
  seed="$(echo "$seed" | xargs)"
  [[ -z "$seed" ]] && continue

  resolved_ips=()
  ip_entries=()
  ip_display=()
  dns_status="ok"
  host_error=""
  host_healthy_ips=0
  ips_json="[]"

  # 1. DNS Resolution: collect every A record, not just the first one.
  if command -v dig >/dev/null 2>&1; then
    while read -r line; do
      [[ -n "$line" ]] && resolved_ips+=("$line")
    done < <(dig +short +time="$TIMEOUT" A "$seed" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
  elif command -v getent >/dev/null 2>&1; then
    while read -r line; do
      [[ -n "$line" ]] && resolved_ips+=("$line")
    done < <(getent ahostsv4 "$seed" 2>/dev/null | awk '{print $1}' | sort -u || true)
  elif command -v host >/dev/null 2>&1; then
    while read -r line; do
      [[ -n "$line" ]] && resolved_ips+=("$line")
    done < <(host -t A "$seed" 2>/dev/null | awk '/has address/ {print $NF}' || true)
  fi

  # Deduplicate while preserving order.
  if [[ ${#resolved_ips[@]} -gt 0 ]]; then
    mapfile -t resolved_ips < <(printf '%s\n' "${resolved_ips[@]}" | awk '!seen[$0]++')
  fi

  if [[ ${#resolved_ips[@]} -eq 0 ]]; then
    dns_status="unresolved"
    host_error="DNS query returned no A records"
    DNS_FAIL_COUNT=$((DNS_FAIL_COUNT + 1))
  else
    for ip in "${resolved_ips[@]}"; do
      TOTAL_IPS=$((TOTAL_IPS + 1))
      ip_cf="no"
      ip_tcp="unreachable"
      ip_healthy="false"
      ip_error=""

      # 2. Cloudflare orange-cloud check.
      if is_cloudflare_ip "$ip"; then
        ip_cf="yes"
        ip_tcp="skipped"
        CF_PROXY_COUNT=$((CF_PROXY_COUNT + 1))
        ip_error="Cloudflare proxy IP; must be grey-cloud DNS-only"
      else
        # 3. Probe TCP P2P port on every address, not only the first.
        if command -v nc >/dev/null 2>&1; then
          if nc -z -w "$TIMEOUT" "$ip" "$PORT" >/dev/null 2>&1; then
            ip_tcp="open"
          fi
        elif timeout "$TIMEOUT" bash -c "</dev/tcp/$ip/$PORT" >/dev/null 2>&1; then
          ip_tcp="open"
        fi

        if [[ "$ip_tcp" == "open" ]]; then
          ip_healthy="true"
          HEALTHY_IPS=$((HEALTHY_IPS + 1))
          host_healthy_ips=$((host_healthy_ips + 1))
        else
          TCP_FAIL_COUNT=$((TCP_FAIL_COUNT + 1))
          ip_error="TCP port $PORT unreachable"
        fi
      fi

      if [[ -z "$host_error" && -n "$ip_error" ]]; then
        host_error="$ip_error on $ip"
      fi
      ip_entries+=("{\"ip\":\"$ip\",\"cf_proxied\":\"$ip_cf\",\"tcp_port_$PORT\":\"$ip_tcp\",\"healthy\":$ip_healthy,\"error\":\"$ip_error\"}")
      ip_display+=("$ip  cf-proxy=$ip_cf  tcp/$PORT=$ip_tcp${ip_error:+  ($ip_error)}")
    done
    ips_json="[$(IFS=,; printf '%s' "${ip_entries[*]}")]"
  fi

  if [[ "$host_healthy_ips" -gt 0 ]]; then
    HEALTHY_HOSTS=$((HEALTHY_HOSTS + 1))
  fi

  RESULTS_JSON+=("{\"hostname\":\"$seed\",\"dns\":\"$dns_status\",\"healthy_ips\":$host_healthy_ips,\"ips\":$ips_json,\"error\":\"$host_error\"}")

  if [[ "$JSON_OUTPUT" -eq 0 ]]; then
    status_icon="[FAIL]"
    if [[ "$host_healthy_ips" -gt 0 ]]; then
      status_icon="[PASS]"
    fi
    printf "%-7s %-32s -> %d/%d healthy IP(s)" \
      "$status_icon" "$seed" "$host_healthy_ips" "${#resolved_ips[@]}"
    if [[ -n "$host_error" ]]; then
      printf " (%s)" "$host_error"
    fi
    echo ""
    for line in "${ip_display[@]}"; do
      printf "        %s\n" "$line"
    done
  fi
done

if [[ "$JSON_OUTPUT" -eq 1 ]]; then
  json_body=$(IFS=,; printf '%s' "${RESULTS_JSON[*]}")
  cat <<EOF
{
  "network": "$NETWORK",
  "port": $PORT,
  "min_healthy": $MIN_HEALTHY,
  "total": $TOTAL_SEEDS,
  "healthy": $HEALTHY_HOSTS,
  "total_ips": $TOTAL_IPS,
  "healthy_ips": $HEALTHY_IPS,
  "dns_failures": $DNS_FAIL_COUNT,
  "cf_proxy_violations": $CF_PROXY_COUNT,
  "tcp_failures": $TCP_FAIL_COUNT,
  "results": [$json_body]
}
EOF
else
  echo "----------------------------------------------------------------------"
  echo "Summary: $HEALTHY_IPS/$TOTAL_IPS seed IP(s) healthy across $HEALTHY_HOSTS/$TOTAL_SEEDS host(s) (DNS failures: $DNS_FAIL_COUNT, CF proxy violations: $CF_PROXY_COUNT, TCP unreachable: $TCP_FAIL_COUNT)"
fi

if (( HEALTHY_IPS < MIN_HEALTHY )); then
  echo "ERROR: only $HEALTHY_IPS healthy seed IP(s); need at least $MIN_HEALTHY" >&2
  exit 1
fi

exit 0
