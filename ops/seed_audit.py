#!/usr/bin/env python3
"""Read-only DNS seed audit for Kovanica networks.

Resolves every A record of each bootstrap name and reports how many seed IPs
are usable. This is a DNS-only check: it does not probe TCP and does not detect
Cloudflare proxying. Use ``scripts/check-dns-seeds.sh`` for the full
DNS + grey-cloud + TCP audit.
"""
import argparse
import socket
import sys

DEFAULT_SEEDS = {
    "testnet": ["testnet.kovanica.online"],
    "mainnet": ["mainnet.kovanica.online"],
}
DEFAULT_PORT = 8000


def split_host_port(seed, default_port):
    """Split ``host`` or ``host:port`` without breaking IPv6 literals."""
    if seed.startswith("["):
        host, _, rest = seed[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else default_port
    if seed.count(":") == 1:
        host, port = seed.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return seed, default_port


def resolve_all(host, port):
    """Return every IPv4 address for *host*, or ``(None, error)``."""
    try:
        infos = socket.getaddrinfo(
            host, port, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        return None, str(exc)
    return sorted({info[4][0] for info in infos}), None


def main():
    parser = argparse.ArgumentParser(
        description="Resolve every A record of the Kovanica bootstrap names."
    )
    parser.add_argument(
        "seeds",
        nargs="*",
        help="hostnames to audit (default: the --network preset)",
    )
    parser.add_argument(
        "--network",
        choices=sorted(DEFAULT_SEEDS),
        default="testnet",
        help="bootstrap preset to use when no hostnames are given",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"port used for the resolution query (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--min-healthy",
        type=int,
        default=2,
        help="minimum number of resolved seed IPs required to exit 0 (default: 2)",
    )
    args = parser.parse_args()

    if args.min_healthy < 0:
        parser.error("--min-healthy must be non-negative")

    seeds = [s.strip() for s in (args.seeds or DEFAULT_SEEDS[args.network])]
    seeds = [s for s in seeds if s]
    resolved_ips = 0
    resolved_hosts = 0

    for seed in seeds:
        host, port = split_host_port(seed, args.port)
        ips, error = resolve_all(host, port)
        if not ips:
            print(f"{seed} -> FAIL: {error or 'no A records'}")
            continue
        resolved_ips += len(ips)
        resolved_hosts += 1
        print(f"{seed} -> {', '.join(ips)}")

    print(
        f"OK {resolved_ips} resolved IP(s) across "
        f"{resolved_hosts}/{len(seeds)} host(s)"
    )
    if resolved_ips < args.min_healthy:
        print(
            f"ERROR: only {resolved_ips} resolved seed IP(s); "
            f"need at least {args.min_healthy}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
