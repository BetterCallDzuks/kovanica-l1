# Kovanica Seed DNS & Explorer DNS Configuration

> **Domain:** `kovanica.online` (owned by Kovanica team)
> **Status:** Active domain, needs DNS records for seed nodes and explorer
> **Consensus impact:** none — DNS / documentation operations only, no consensus or ledger rule change.

---

## 1. Seed Node DNS Records

### Multi-seed architecture (3+ seeds per network)

| Network | Record | Type | Value | TTL | Notes |
|---------|--------|------|-------|-----|-------|
| **Testnet** | `testnet.kovanica.online` | A | 3+ seed IPs (one A record per host) | 300 | Canonical bootstrap; grey-cloud only |
| **Testnet** | `seed.kovanica.online` | A | dynamic seeder zone | 60 | Crawler-refreshed; grey-cloud only |
| **Mainnet** | `mainnet.kovanica.online` | A | 3+ seed IPs (one A record per host) | 300 | Canonical bootstrap; grey-cloud only |
| **Mainnet** | `seed.kovanica.online` | A | dynamic seeder zone | 60 | Shared seeder; grey-cloud only |

**Critical:** These must be **DNS-only (grey-cloud)** records in Cloudflare — **no orange-cloud proxy**. P2P traffic is plaintext TCP on port 8000 and will not work through Cloudflare's HTTP proxy.

> **Naming conflict:** `testnet.kovanica.online` currently serves the web portal
> and `mainnet.kovanica.online` is an orange-cloud web surface. If they stay web
> names, use `seed.testnet.kovanica.online` / `seed.mainnet.kovanica.online` for
> P2P instead. This is an open decision; see `docs/LAUNCH-READINESS-5D.md` §3.1.

### Legacy aliases (retired)

| Record | Type | Value | Notes |
|--------|------|-------|-------|
| `seed1.kovanica.online` | — | — | Retired 2026-11-30; do not recreate |
| `seed3.kovanica.online` | — | — | Retired; do not recreate |
| `seed1.kovanica.io` | — | — | Legacy; do not use |
| `seed3.kovanica.io` | — | — | Legacy; do not use |

All validator and regular nodes should configure the canonical name through
`dns_seeds`:

```bash
# Testnet
KOVANICA_DNS_SEEDS=testnet.kovanica.online:8000
# Mainnet
KOVANICA_DNS_SEEDS=mainnet.kovanica.online:8000
```

`dns_seeds` is preferred over `bootnodes` for the canonical name: the node
resolves **every** A record and adds one bootstrap peer per address. One dead
seed therefore does not stop bootstrap. `bootnodes` remains available for
explicit `host:port` or multiaddr entries.

Testnet and mainnet both need **3+ seed hosts on distinct machines/regions**,
each with a grey-cloud A record under the canonical name. Do not point peers at
a single numeric address or at a name that resolves to only one IP.

---

## 2. Explorer & Public Services DNS

### explorer.kovanica.online (Phase 23)

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `explorer.kovanica.online` | CNAME | `<cloudflare-pages-domain>.pages.dev` | **Proxied (orange-cloud)** | Cloudflare Pages deployment |
| `explorer` | CNAME | `<cloudflare-pages-domain>.pages.dev` | Proxied | Apex subdomain |

### wallet.kovanica.online (Phase 23.2)

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `wallet.kovanica.online` | CNAME | `<cloudflare-pages-domain>.pages.dev` | Proxied | Web wallet deployment |

### rpc.kovanica.online (public RPC endpoint)

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `rpc.kovanica.online` | CNAME | `<rpc-server-domain>` | **DNS-only (grey-cloud)** | Direct RPC, no HTTP proxy. Mainnet. Console chain id 1, not open yet. |
| `rpc-testnet.kovanica.online` | CNAME | `<testnet-rpc-domain>` | DNS-only | Testnet RPC. This is the canonical testnet host (chain id 2). Do not add `testnet-rpc` or `testnet.kovanica.online`. |

### console.kovanica.online

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `console.kovanica.online` | CNAME | `<kovanica-console>.pages.dev` | **Proxied (orange-cloud)** | Kovanica Console (Cloudflare Pages project `kovanica-console`) |

The console is the interactive site. The explorer stays read-only. Browser calls to the RPC need the node CORS allowlist (`https://console.kovanica.online`, plus `http://127.0.0.1:5173` and `http://localhost:5173` for local dev). The public RPC records stay grey-cloud, so Cloudflare will not add those headers.

### faucet-testnet.kovanica.online

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `faucet-testnet.kovanica.online` | CNAME | `<faucet-host>` | **DNS-only** | `kovanica-faucet` `POST /faucet`. Testnet only. Same browser origin allowlist as the RPC. |

### status.kovanica.online (Phase 23.3)

| Record | Type | Value | Proxy | Notes |
|--------|------|-------|-------|-------|
| `status.kovanica.online` | CNAME | `<status-page-domain>` | Proxied | Status page (Cloudflare Pages or external) |

---

## 3. Cloudflare Configuration

### Page Rules for explorer.kovanica.online

| Pattern | Settings |
|---------|----------|
| `explorer.kovanica.online/*` | Cache Level: Standard, Edge Cache TTL: 30s, Always Online: On |
| `explorer.kovanica.online/api/*` | Cache Level: Bypass, Security Level: Low |

### WAF Rules

| Rule | Action |
|------|--------|
| Block known malicious IPs (Threat Intelligence) | Block |
| Rate limit `/rpc` to 100 req/min per IP | Challenge |
| Allow all traffic from known validator IPs | Allow |

### SSL/TLS

| Setting | Value |
|---------|-------|
| SSL Mode | Full (Strict) |
| Always Use HTTPS | On |
| Minimum TLS Version | 1.2 |
| Automatic HTTPS Rewrites | On |

---

## 4. DNS Verification Checklist

Before testnet launch:

- [ ] `dig +short testnet.kovanica.online` → returns **at least 2** A records (target 3), none a Cloudflare proxy IP
- [ ] `dig +short mainnet.kovanica.online` → returns **at least 2** A records (target 3), none a Cloudflare proxy IP
- [ ] `./scripts/check-dns-seeds.sh --network testnet --min-healthy 2` → exit 0
- [ ] `./scripts/check-dns-seeds.sh --network mainnet --min-healthy 2` → exit 0
- [ ] `for ip in $(dig +short testnet.kovanica.online); do nc -zv "$ip" 8000; done` → connects on **each** resolved seed IP (plaintext TCP)
- [ ] `for ip in $(dig +short mainnet.kovanica.online); do nc -zv "$ip" 8000; done` → connects on **each** resolved seed IP
- [ ] `curl -I https://explorer.kovanica.online` → returns 200, Cloudflare headers present
- [ ] `curl -I https://explorer.kovanica.online/rpc` → 404 (no RPC on explorer)
- [ ] SSL Labs grade: A+ for all subdomains
- [ ] DNSSEC enabled on `kovanica.online`

---

## 5. Cloudflare Pages Deployment (explorer)

### Build Configuration

```yaml
# Cloudflare Pages build settings
build_command: npm run build
build_output_directory: dist
root_directory: packages/web
node_version: 20
```

### Environment Variables

| Variable | Value |
|----------|-------|
| `VITE_RPC_URL` | `https://rpc.kovanica.online` (explorer production) / `http://127.0.0.1:8545` (dev) |
| `VITE_CHAIN_ID` | `2` (testnet) / `1` (mainnet) |

The console does not use these variables. Its network table is `packages/console/src/network.ts`. Testnet RPC is `https://rpc-testnet.kovanica.online/rpc`.

### Custom Domain Setup

1. Add `explorer.kovanica.online` as custom domain in Cloudflare Pages
2. Cloudflare automatically provisions SSL (Let's Encrypt or Cloudflare Universal SSL)
3. DNS record created automatically (CNAME to `<project>.pages.dev`)
4. Verify SSL certificate issuance

---

## 6. Seed Node Operator SOP

### Hardware Requirements

| Component | Spec |
|-----------|------|
| CPU | 4+ cores (ARM64 or x86_64) |
| RAM | 8 GB minimum (16 GB recommended) |
| Storage | 500 GB NVMe (OS + DB) |
| Network | 1 Gbps unmetered, static IP |
| OS | Ubuntu 22.04 LTS or Debian 12 |

### Software Stack

```bash
# Install Docker
curl -fsSL https://get.docker.com | sh

# Clone repo
git clone https://github.com/BetterCallDzuks/kovanica-l1.git
cd kovanica

# Generate validator keys (offline, one-time)
./ops/docker/validators/generate.sh

# Run seed node (no validator key, no mining)
docker compose -f docker-compose.seed.yml up -d
```

### docker-compose.seed.yml

```yaml
version: '3.8'
services:
  seed:
    image: kovanica-node:local
    restart: unless-stopped
    network_mode: host
    environment:
      KOVANICA_LISTEN_ADDR: "0.0.0.0:8000"
      KOVANICA_DNS_SEEDS: "testnet.kovanica.online:8000"
      KOVANICA_MAX_PEERS: "50"
      # KOVANICA_RPC_AUTH: set a bearer token; never disable on a public host
      KOVANICA_RPC_RATE_LIMIT_PER_MIN: "0"
      RUST_LOG: "info"
    volumes:
      - seed-data:/var/lib/kovanica
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 60s
volumes:
  seed-data:
```

### Monitoring

- Prometheus scrape: `http://<seed-ip>:9090/metrics`
- Grafana dashboard: import `ops/grafana/kovanica-overview.json`
- Alerting: peer_count < 2 for 5m → PagerDuty

---

## 7. Launch Sequence

### Phase 1: Seed Nodes (T-2 weeks)
1. [ ] Domain `kovanica.online` already registered ✅
2. [ ] Provision **3+** seed hosts for testnet (distinct machines/regions)
3. [ ] Deploy the seed node on each host with `docker-compose.seed.yml`
4. [ ] Add **3+** grey-cloud A records under `testnet.kovanica.online` (TTL 300)
5. [ ] Verify every address: `./scripts/check-dns-seeds.sh --network testnet --min-healthy 2`
6. [ ] Configure peers with `KOVANICA_DNS_SEEDS=testnet.kovanica.online:8000`
7. [ ] For mainnet: provision **3+** seed hosts and add 3+ A records under `mainnet.kovanica.online`

### Phase 2: Genesis Ceremony (T-1 week, Hybrid PoW + GHOSTDAG, NoStake82M)
1. [ ] Collect bootstrap seed public keys (zero stake) via PR
2. [ ] Run `ops/genesis/ceremony.sh` to generate `genesis_validators.toml` with bootstrap identities (0 stake) and `genesis_validators.toml`
3. [ ] Cut canonical genesis bundle `kovanica-testnet-genesis.tar.gz` (`genesis_validators.toml`, `funded_accounts.toml`) and verify `SHA256SUMS` + embedded `expected-tag: 2-24cdb5fadd98b207`
4. [ ] Verify genesis tag via `kovanica-node network-tag` matches `2-24cdb5fadd98b207` across all nodes

### Phase 3: Testnet Launch (T-0)
1. [ ] Deploy explorer to Cloudflare Pages
2. [ ] Add DNS records for `explorer.kovanica.online` (proxied)
3. [ ] Deploy faucet CI job (kvnc GitHub Actions were removed 2026-10-23, PR #78; CI moves to kovanica-protocol, PRO-14)
3. [ ] Announce testnet: seeds, faucet, explorer, RPC endpoints
4. [ ] Monitor `#testnet` Discord channel for issues

### Phase 4: Mainnet Preparation (T+4 weeks)
1. [ ] External security audit
2. [ ] Bug bounty program launch
3. [ ] Mainnet freeze checklist (see `docs/MAINNET-FREEZE-CHECKLIST.md`)
3. [ ] Genesis ceremony for mainnet
4. [ ] Mainnet launch

---

## 8. References

- `docs/MAINNET-FREEZE-CHECKLIST.md` — full testnet/mainnet freeze checklist
- `docs/TOKENOMICS.md` — genesis allocation numbers
- `ops/genesis/ceremony.sh` — genesis ceremony / key generation script
- `ops/docker/` — docker compose files
- `crates/kovanica-faucet/` — faucet crate
- `ops/grafana/kovanica-overview.json` — Grafana dashboard
- `ops/prometheus/alerts.yml` — alerting rules