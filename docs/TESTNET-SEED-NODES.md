# Testnet seed nodes — kovanica L1

**Network:** kovanica-testnet (chain ID 2). Node release: `v1.0.3-node`.
**Network Tag:** `2-cacc3b6fc60b798b`
**Topology:** 3+ seed hosts behind one grey-cloud DNS name (target; no hosts are live as of 2026-11-30)
**External peers:** bootstrap at `seed.testnet.kovanica.online:8000`. The name resolves to every seed IP; nodes try each address.
**P2P:** TCP 8000, libp2p swarm
**RPC:** 8545 (loopback-only on seeds)

> **Status (2026-11-30):** The old `seed1` host was not project-owned and is
> gone; the public testnet is down. The replacement fleet is **not ordered**
> yet. See `docs/LAUNCH-READINESS-5D.md` §3.2. The names below are the target
> scheme, not a live inventory.
>
> **DNS conflict:** `testnet.kovanica.online` currently serves the web portal.
> If it stays the portal, use `seed.testnet.kovanica.online:8000` for P2P. See
> `docs/LAUNCH-READINESS-5D.md` §3.1.

## Seed nodes

| # | Hostname | Records | Role | Key/Config |
|---|---|---|---|---|
| — | `testnet.kovanica.online` | 3+ A records (one per seed), grey-cloud | Canonical bootstrap entry; resolves to every seed | — |
| 1 | `seed1.testnet.kovanica.online` | A (optional label) | Seed instance 1 | `seed1.env` |
| 2 | `seed2.testnet.kovanica.online` | A (optional label) | Seed instance 2 | `seed2.env` |
| 3 | `seed3.testnet.kovanica.online` | A (optional label) | Seed instance 3 | `seed3.env` |

**All seed nodes run with `mine=0 faucet=0 operator=0 allow_reset=0`.**

## Topology note

Peers only need `seed.testnet.kovanica.online:8000`. It must return one A record per
seed host, on distinct hosts and ideally distinct regions. A node adds every
resolved address as a bootstrap peer, so one dead seed does not stop bootstrap.
There is no `seed1`-only topology and no `seed1.kovanica.online` public alias.

`seed.kovanica.online` is the dynamic DNS seeder zone (RFC 1035), refreshed by
the crawler. It is a discovery fallback, not the canonical bootstrap entry.

## Automated diagnostics & reachability probe

Seed DNS resolution (grey-cloud, no Cloudflare HTTP proxy) and TCP port 8000 P2P
reachability are verified per resolved IP using `scripts/check-dns-seeds.sh`:

```bash
# Full testnet audit; exits non-zero below two healthy seed IPs
./scripts/check-dns-seeds.sh --network testnet --min-healthy 2

# Structured JSON report
./scripts/check-dns-seeds.sh --network testnet --json

# DNS-only audit of every A record
python3 ops/seed_audit.py --network testnet

# Probe specific names with a custom timeout
./scripts/check-dns-seeds.sh -s testnet.kovanica.online -p 8000 -t 3
```

Diagnostic audit criteria:

1. **DNS resolution:** the bootstrap name returns every expected A record.
2. **Cloudflare grey-cloud:** no resolved IP falls within a Cloudflare proxy CIDR.
3. **P2P reachability:** TCP port 8000 answers on **each** seed IP, not only the
   first one.
4. **Threshold:** the script exits non-zero when fewer than `--min-healthy`
   (default 2) seed IPs are healthy.

## Operations

### Systemd services

Kovanica seed nodes use standard systemd services from `ops/systemd/`:

* **Standalone node**: `systemctl start kovanica-node.service` (configured via `/etc/kovanica/kovanica.env`)
* **Multi-instance seed**: `systemctl start kovanica-seed@1.service` (configured via `/etc/kovanica/seed1.env`)

```bash
# Start seed node service
sudo systemctl enable --now kovanica-seed@1.service

# View seed logs
sudo journalctl -u kovanica-seed@1.service -f
```

### Automated fleet cutover

To migrate from legacy `kvnc-*` services and paths to standard `kovanica-*`:

```bash
# 1. Pre-flight dry run validation (read-only, does not modify system):
sudo bash scripts/cutover-vps-systemd.sh --dry-run

# 2. Execute cutover:
sudo bash scripts/cutover-vps-systemd.sh --execute
```

> **Ops note (unit & env naming):** Seed systemd units and wrapper scripts must use `kovanica-*` unit names (`kovanica-node.service` or `kovanica-seed@<N>.service`) and `KOVANICA_*` environment variables, with checkout path `/root/Projects/kovanica` (or `${KOVANICA_ROOT}`).

### Health checks

```bash
curl -s http://127.0.0.1:8545/health
curl -s -X POST http://127.0.0.1:8545/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"kovanica_blockNumber","params":[]}'
```

### DNS

- `testnet.kovanica.online` → 3+ A records, one per seed (grey cloud, TTL 300)
- `seed.kovanica.online` → dynamic seeder zone (grey cloud)
- `seedN.testnet.kovanica.online` → optional per-host labels; peers never need them
- No `seed1.kovanica.online` alias. Legacy `seed1`/`seed3` names are retired.

For mainnet DNS seed requirements, see [docs/SEED-DNS-AUDIT.md](SEED-DNS-AUDIT.md).

### Binaries

- seed hosts: `/usr/local/bin/kovanica-node`
- published release (`v1.0.3-node`, commit `308b765`):
  - `kovanica-node-x86_64-linux.tar.gz` (`sha256: b1f608a776c424cb492be85e52e3a8d84fe673e73e51de709703f200ebf66d63`)
  - `kovanica-node-aarch64-linux.tar.gz` (`sha256: 62b14e1d9f84e27e47424381348f7a9d1063722c97e965ebc7bf5a2f64963f3f`)
  - `kovanica-testnet-genesis.tar.gz` (`sha256: ca285b3fdcf764586e77ad1e26f65d9759e380a63f0d100e34e1332dc2acc9f9`, `expected-tag: 2-cacc3b6fc60b798b`)

### Data dirs

- `/var/lib/kovanica` (node daemon) or `/var/lib/kovanica-seed<N>` (seed instances), owned by `kovanica:kovanica` (0750).
