# Kovanica Launch Readiness — 5-Day Plan

**Status:** Draft — DNS/audit decisions incorporated; **hosting is NOT decided and
NOT ordered** (see §3.2 and §10).
**Created:** 2026-11-30
**Scope:** Relaunch kovanica-testnet and prepare kovanica-mainnet after losing the
`seed1` VPS (not owned by the project). The replacement VPS is expected online in
about five days.

> **⚠️ Notice (2026-11-30):** The Hostinger fleet in §3.2 is a **proposal only**.
> No host, plan, region or budget has been approved or ordered. Do not provision
> hosts, hardcode the proposed hostnames, or assume the network is up. When Toni
> confirms and orders the fleet, replace this notice with the real inventory.

**Goal:** make the next testnet/mainnet launch reproducible and resilient, with no
single-VPS dependency and no undocumented manual steps.

**Related docs:** `docs/TESTNET-SEED-NODES.md`, `docs/SEED-DNS-AUDIT.md`,
`docs/TESTNET-RESET.md`, `docs/MAINNET-RUNBOOK.md`, `docs/KEY-CEREMONY.md`,
`docs/MAINNET-FREEZE-CHECKLIST.md`, `docs/INFRA-SURFACES.md`,
`ops/systemd/README.md`, `ops/testnet/README.md`.

---

## 1. Why this plan exists

The current public testnet depends on one host (`seed1.kovanica.online`). That host
was not owned by the project and is now gone, so the network is down. The same
single-host assumption appears in config examples, docs, release notes and the
seed audit script. As of 2026-11-30 no replacement host has been ordered; §3.2 is
a proposal, not an inventory.

The five-day window is enough to remove that assumption, prepare a repeatable VPS
bootstrap, and rehearse the relaunch before the new host arrives.

## 2. Goals and non-goals

### Goals

- At least **3 seed hosts** for testnet and mainnet, on distinct machines and
  regions, with DNS-only records. Hostinger is the proposed primary provider
  (pending decision); add one non-Hostinger mainnet seed when an account is
  available.
- A node must start and sync when **any one seed is unavailable**.
- Fresh Ubuntu 24.04 VPS to working node in **one documented command** (idempotent).
- Deterministic genesis bundle, recorded hash, and a tested reset/cutover procedure.
- Monitoring, alerts, backups and restore drill before launch.
- Web/apps/SDK/playground defaults updated to the new endpoints.
- A full staging rehearsal and an explicit go/no-go gate.

### Non-goals

- Consensus, tokenomics or protocol parameter changes.
- Changing the audit scope unless the auditor requires it.
- Moving the mainnet date unless the audit or launch rehearsal forces it.

## 3. Operating principles

1. **No single point of failure.** N+2 seeds on separate hosts/regions (separate
   providers where possible), DNS-only for P2P.
2. **Infra as code.** No snowflake VPS; every change is in `ops/`.
3. **Config through env files.** No secrets in git; `/etc/kovanica/*.env` is `0600`.
4. **Deterministic artifacts.** Genesis, snapshots and releases have recorded hashes.
5. **Reversible by default.** Every cutover has a rollback step.
6. **Observability before launch.** If it is not monitored, it is not ready.

### 3.1 DNS scheme (decided)

| Name | Purpose | Records | Proxy |
|---|---|---|---|
| `seed.kovanica.online` | Dynamic DNS seeder zone (RFC 1035), refreshed by the crawler | A records for healthy peers | Grey-cloud only |
| `testnet.kovanica.online` | Canonical public testnet bootstrap | 3+ A records (one per seed host) | Grey-cloud only |
| `mainnet.kovanica.online` | Canonical public mainnet bootstrap | 3+ A records (one per seed host) | Grey-cloud only |

- Peers configure `KOVANICA_DNS_SEEDS=seed.testnet.kovanica.online:8000` or
  `seed.mainnet.kovanica.online:8000`; the resolver returns every seed IP, so one dead
  seed does not stop bootstrap. `KOVANICA_BOOTNODES` still accepts explicit
  `host:port` or multiaddr entries.
- `seed.kovanica.online:8000` stays the dynamic discovery fallback and can be
  added to `KOVANICA_DNS_SEEDS` as a second entry.
- Per-host names such as `seed1.testnet.kovanica.online` are optional operational
  labels; peers never need them.
- No `seed1.kovanica.online` public alias. P2P records must never be orange-cloud
  proxied.

> **Naming conflict to resolve before launch.** Today `testnet.kovanica.online`
> is the testnet **web portal** (nginx → web app) and `mainnet.kovanica.online`
> is an **orange-cloud** web surface. A P2P bootstrap name must be grey-cloud and
> resolve to seed IPs on TCP 8000, so the same name cannot do both without a
> decision:
>
> 1. move the web portal to `www.` / `portal.` and use the bare names for P2P;
> 2. keep the bare names for web and use `seed.testnet.kovanica.online` /
>    `seed.mainnet.kovanica.online` for P2P; or
> 3. co-locate nginx on the seed hosts and serve both from the same name.
>
> **Decided (2026-12-07 — Option A):** Bare `kovanica.online`, `testnet.kovanica.online`, and `mainnet.kovanica.online` stay Cloudflare-proxied HTTPS via `kovanica-tunnel` (Armbian staging host); grey-cloud `seed.testnet.kovanica.online:8000` and `seed.mainnet.kovanica.online:8000` serve P2P TCP `:8000`.

### 3.2 Hosting fleet (proposal — NOT decided, NOT ordered)

> **Status: open.** This is a recommendation for Toni to approve or change. No VPS
> has been ordered, no budget is committed, and the hostnames below are
> placeholders. Do not treat them as live infrastructure.

Proposed provider: **Hostinger VPS (KVM)**. All hosts would run Ubuntu 24.04 LTS
with one static IPv4 and be provisioned from `ops/provision/`. Regions are chosen
so that no two seeds of the same network share a data centre.

**Phase 1 — testnet relaunch (4 VPS)**

| Host | Plan | Region | Runs |
|---|---|---|---|
| `kvnc-t-seed-1` | KVM 2 — 2 vCPU / 8 GB / 100 GB | Germany | testnet seed + DNS seeder crawler |
| `kvnc-t-seed-2` | KVM 2 | France | testnet seed |
| `kvnc-t-seed-3` | KVM 2 | United Kingdom | testnet seed |
| `kvnc-t-svc` | KVM 4 — 4 vCPU / 16 GB / 200 GB | Lithuania | public RPC, explorer, faucet, indexer, web, monitoring |

**Phase 2 — mainnet (add 4 VPS, 8 total)**

| Host | Plan | Region | Runs |
|---|---|---|---|
| `kvnc-m-seed-1` | KVM 2 | Germany | mainnet seed |
| `kvnc-m-seed-2` | KVM 2 | France | mainnet seed |
| `kvnc-m-seed-3` | KVM 2 | USA (Phoenix) | mainnet seed |
| `kvnc-m-svc` | KVM 4 | United Kingdom | mainnet RPC, explorer, faucet, indexer |

**Optional — operations (add 1 VPS, 9 total)**

| Host | Plan | Region | Runs |
|---|---|---|---|
| `kvnc-ops` | KVM 1 — 1 vCPU / 4 GB / 50 GB | Lithuania | Prometheus/Grafana, status page, off-host backup target |

Why this shape:

- **3 seeds per network** is the minimum that still bootstraps after one host dies.
  Two is not enough; one is exactly the current failure.
- **Seeds are separate from services.** A busy public RPC, explorer rebuild or web
  deploy must not restart or saturate a bootstrap node.
- **Testnet and mainnet are separate hosts.** A testnet re-genesis, experiment or
  compromise must not touch mainnet bootstrap.
- **Regions are spread** so a single data-centre incident removes at most one seed
  per network.

Residual risk: every host is on Hostinger. A Hostinger account, billing or
provider-wide outage still removes all seeds. Before mainnet, add **one seed on a
different provider** (any small VPS with a static IPv4 and inbound TCP 8000) and put
its IP in `mainnet.kovanica.online`. Strongly recommended; not a testnet blocker.

Indicative cost (24-month term / renewal, Nov 2026; promos vary):

| Phase | VPS | Monthly (term) | Monthly (renewal) |
|---|---|---|---|
| 1 — testnet | 4 | ~$40 | ~$74 |
| 2 — mainnet | 8 | ~$80 | ~$148 |
| + ops | 9 | ~$86 | ~$160 |

Notes:

- KVM 1 is only for the ops box. Seeds use KVM 2; services use KVM 4.
- 100 GB is enough at launch; monitor disk and resize a seed to KVM 4 if the chain
  outgrows it.
- Verify Hostinger's firewall allows inbound TCP 8000 and that no DDoS/bot
  protection intercepts P2P. Port 8000 stays off Cloudflare.
- Enable Hostinger snapshots **and** copy backups to a different region or
  provider; same-provider backups do not survive a provider outage.

---

## 4. Day-by-day plan

### Day 1 — Multi-seed and config hardening

**Objective:** remove `seed1`-only assumptions from code, config, scripts, docs and
release notes; prove the node survives one dead seed.

**Tasks** *(completed via PR #44)*

- [x] Inventory all references:
  `rg -n "seed1|seed1-only|single seed|seed2 and seed3" --glob '!target'`.
- [x] Apply the decided DNS scheme (see §3.1): `testnet.kovanica.online` and
  `mainnet.kovanica.online` each return every seed IP; `seed.kovanica.online`
  remains the DNS seeder zone.
- [x] Update `config.example.toml` to document `dns_seeds` as the canonical path
  (`seed.testnet.kovanica.online:8000` / `seed.mainnet.kovanica.online:8000`) and keep
  `bootnodes = []` for explicit entries.
- [x] Update `ops/testnet/seed1.env.example` and `seed3.env.example`; add a
  `seed2.env.example`; set
  `KOVANICA_DNS_SEEDS=seed.testnet.kovanica.online:8000,seed.kovanica.online:8000`.
- [x] Update docs that currently claim seed1-only:
  `README.md`, `node/README.md`, `node/scripts/install.sh`,
  `docs/TESTNET-SEED-NODES.md`, `docs/SEED-DNS-AUDIT.md`, `docs/MINING.md`,
  `docs/INFRA-SURFACES.md`, `docs/EXPLORER.md`, `docs/AUDIT-SCOPE.md`,
  `docs/AUDIT-CHECKLIST.md`, `docs/AUDITOR-INVITATION.md`,
  `docs/MAINNET-FREEZE-CHECKLIST.md`.
- [x] Update `.github/workflows/release-node.yml` release notes to use
  `seed.testnet.kovanica.online:8000` instead of `seed1.kovanica.online:8000`.
- [x] Add config validation in the node: **duplicates are rejected**; an empty
  bootstrap list is **allowed** (a seed may legitimately start with no peers);
  log a warning when the DNS seeds resolve to fewer than two IPs.
- [x] Add unit tests that resolve a bootstrap name with 3 A records, assert every
  distinct address becomes a peer, and assert duplicate entries are rejected.
  The live "one IP unreachable" failover test runs on the real fleet (Day 4/5).
- [x] Extend `scripts/check-dns-seeds.sh`:
  - resolve every A record for `testnet.kovanica.online` (not just one hostname);
  - add `--min-healthy N` (default 2) and exit non-zero when below it;
  - keep `--json` output stable for automation.
- [x] Update `ops/seed_audit.py` to resolve every A record and accept
  `--network` / `--min-healthy`.
- [x] Update `kovanica-web` and `kovanica-apps` defaults (see cross-repo table).

**Acceptance**

- CI runs `cargo test -p kovanica-node` (config + DNS-seed unit tests) green.
- `bash scripts/check-dns-seeds.sh --network testnet --min-healthy 2` exits 0 with
  at least two healthy IPs and non-zero with fewer.
- No remaining `seed1-only` / `single seed` claims in current docs.
- Live failover (one of three seed IPs unreachable) is verified on the deployed
  fleet, not claimed from a unit test.

### Day 2 — VPS provisioning and services

**Objective:** a fresh Ubuntu 24.04 host becomes a production-ready Kovanica host
with one command, repeatably.

**Tasks** *(skeleton & roles merged via PRs #45–#47; live fleet rollout awaits §3.2 approval)*

- [x] Add `ops/provision/`:
  - `README.md` (preconditions, DNS, secrets, rollback);
  - `cloud-init.yaml` (user, SSH keys, packages, unattended upgrades);
  - `ansible/playbook.yml` plus roles `common`, `kovanica`, `nginx`, `certbot`,
    `monitoring`, `backup` (all 18 YAML files validated).
- [ ] If and when §3.2 is approved, encode the Phase 1 fleet in
  `ops/provision/inventory.yml` (host, region, role); keep secrets in a separate
  untracked vault file.
- [x] `common`: non-root sudo user, SSH hardening, UFW, fail2ban, chrony,
  unattended-upgrades, sysctl, log rotation (role implemented in PR #46).
- [x] `kovanica`: install release binary + checksum, create `/etc/kovanica`,
  `/var/lib/kovanica*`, install `ops/systemd/*`, render env files with `0600` (role implemented in PR #46).
- [x] Add missing units if confirmed missing: `kovanica-indexer.service` + `kovanica-indexer.env.example` and `kovanica-web.service` + `kovanica-web.env.example` added under `ops/systemd/`; documented in `ops/systemd/README.md` that JSON-RPC/WS runs embedded inside `kovanica-node.service` (no standalone `kovanica-rpc` binary).
- [x] Nginx/certbot: web, explorer, RPC, faucet (role implemented in PR #47; P2P stays direct TCP 8000 and is never proxied by Cloudflare).
- [ ] DNS (owner: Toni, Cloudflare): create/update grey-cloud records for
  `testnet.kovanica.online` and `mainnet.kovanica.online` (3+ A records each) and
  the `seed.kovanica.online` seeder zone; TTL 300, proxy disabled.
- [x] Monitoring: node_exporter, Prometheus, blackbox probes, existing dashboards
  and alert rules from `ops/monitoring/`; validated with
  `python3 ops/monitoring/validate-monitoring.py` (189 metrics, 33 panels, 19 rules).
- [x] Backups: daily `/var/lib/kovanica*` + `/etc/kovanica` snapshot role implemented (PR #47); restore drill pending clean VM.
- [x] Firewall: expose only 22/80/443 and 8000; RPC bound to loopback (role implemented in PR #46).

**Acceptance**

- Running the playbook twice produces no unexpected changes (idempotent).
- Reboot survives; all units active; health endpoints answer.
- Port scan shows only the intended ports.
- Restore drill on a clean VM brings a node back from backup.

### Day 3 — Testnet relaunch

**Objective:** a new public testnet on three seeds, with faucet, RPC, explorer and
snapshot verified.

**Tasks**

- [x] Re-genesis verified on chain ID `2` from canonical `testnet/chain2/`; reproduces canonical tag `2-cacc3b6fc60b798b` (no cross-repo tag break). Recorded in `docs/TESTNET-RESET.md` (PR #49).
- [x] Generate the genesis bundle deterministically; refreshed for owner-custody re-genesis on `v1.0.3-node` (`308b765`) with SHA256 `ca285b3fdcf764586e77ad1e26f65d9759e380a63f0d100e34e1332dc2acc9f9` recorded in `docs/TESTNET-RESET.md`, `docs/TESTNET-SEED-NODES.md`, and release notes.
- [ ] Generate P2P keys on each fleet host with `ops/testnet/gen-p2p-key.sh`; back up
  offline; never commit (staging Armbian seed key backed up to `0600` archive).
- [ ] Once §3.2 is approved and ordered, provision `kvnc-t-seed-1..3` (DE/FR/UK)
  and `kvnc-t-svc` (LT); grey-cloud DNS, TTL 300.
- [ ] Fund the faucet and verify per-IP/per-address limits (verified on local Armbian seed; fleet cutover pending).
- [ ] Create and publish a state snapshot; verify lightnode sync from it.
- [x] Update `docs/TESTNET-SEED-NODES.md`, `docs/TESTNET-RESET.md`, `kovanica-web` (`/download/*` & seed defaults), and `kovanica-apps` bootstrap defaults.
- [ ] Bring up explorer, public RPC and status page against the new chain.

**Acceptance**

- 3/3 seeds healthy; chain produces blocks for 24h without intervention.
- Killing/restarting one seed does not stall the network.
- Faucet dispenses; explorer shows blocks; lightnode syncs from snapshot.
- `scripts/dress-rehearsal-3node.sh`, soak and chaos suites pass.

### Day 4 — Mainnet readiness

**Objective:** mainnet can launch with the same resilience, not a new single VPS.

**Tasks**

- [x] Dry-run the key ceremony with `ops/genesis/ceremony.sh` and
  `docs/KEY-CEREMONY.md`; verified `--generate-keys` refusal, byte-identical determinism against `mainnet/`, and canonical tag `1-9b919beb41437b4e` (bundle SHA256 `d7bc791fd2496b325eff31a62f91ecf1e52c40c0789cc75fbd469f4a40066ebf`).
- [x] Freeze and verify the deterministic genesis hash (`mainnet/SHA256SUMS` verified); mainnet release bundle cut verified locally.
- [x] Produce release artifacts with checksums (`v1.0.3-node`: x86_64, aarch64, chain-2 genesis bundle, `SHA256SUMS`); verified clean-host `node/scripts/install.sh --no-service` install end-to-end.
- [ ] Once §3.2 is approved and ordered, provision `kvnc-m-seed-1..3` (DE/FR/US)
  and `kvnc-m-svc` (UK); DNS-only; monitoring and backups applied.
- [ ] Add one non-Hostinger mainnet seed if an account is available (§3.2 residual
  risk).
- [ ] Walk `docs/MAINNET-FREEZE-CHECKLIST.md` and close open items.
- [ ] Verify independent community seed nodes & miners can bootstrap and mine cleanly via `seed.testnet.kovanica.online:8000` / `seed.mainnet.kovanica.online:8000`.
- [ ] Rehearse `docs/MAINNET-RUNBOOK.md` incident paths (stalled height, partition,
  corrupt store, double miner).

**Acceptance**

- Ceremony dry run signed off; genesis hash reproducible on two machines.
- Release candidate installs on a clean host and joins staging.
- Three mainnet seeds healthy in staging; no single provider dependency.
- Audit findings closed or explicitly accepted.

### Day 5 — Rehearsal and cutover

**Objective:** full staging dry run and a documented go/no-go.

**Tasks**

- [ ] End-to-end dry run: provision → genesis → 3 seeds → miner → RPC → explorer →
  faucet → web.
- [ ] Chaos: kill a seed, partition a node, restart, verify recovery and alerts.
- [ ] Soak: 10-minute smoke, then 1-hour run if time allows.
- [ ] Backup/restore drill on a clean VM.
- [ ] Prepare status page and maintenance banner; define incident comms.
- [ ] Lower DNS TTL 24h before cutover; prepare rollback records.
- [ ] Run the go/no-go checklist and publish the result.

**Acceptance**

- All smoke tests pass; no P1/P2 issues.
- Rollback path tested.
- Status page green; runbooks updated with actual hostnames and commands.
- Go/no-go signed off.

---

## 5. Cross-repo work

| Repo | Work | Acceptance |
|---|---|---|
| `kovanica-l1` | Seeds, config, ops, genesis, runbooks | Multi-seed tests green; release artifacts reproducible |
| `kovanica-web` | `src/lib/public-config.ts`, `src/lib/networkConstants.ts`, `.env.example`, docs, maintenance banner | No stale seed hostnames; banner works; deploy verified |
| `kovanica-apps` | Android node README, wallet/desktop network defaults | New endpoints; no stale seed hostnames |
| `kovanica-sdk` | Default RPC/seed config and tests | SDK connects to new testnet |
| `kovanica-playground` | Default endpoints and docs | Playground works against new RPC |
| `kovanica-game` | Chain ID/RPC/relayer config | Game server connects to new testnet |

## 6. Security and secrets

- [ ] Revoke the personal access token used during this cleanup; delete the local
  `.env` after use.
- [ ] SSH keys only, no password auth; fail2ban and UFW on every host.
- [ ] Secrets only in `/etc/kovanica/*.env` (`0600`), never in git or docs.
- [x] Run `gitleaks`, `cargo audit` and `cargo deny` before launch (PR #48 bumped `snow` to `0.10.2`, clearing `RUSTSEC-2026-0626`; all CI gates green).
- [x] Publish release checksums and verify them on install (`v1.0.3-node` `SHA256SUMS` published and verified via `node/scripts/install.sh --no-service`).

## 7. Risk register

| Risk | Impact | Mitigation | Owner |
|---|---|---|---|
| New VPS arrives late | Launch slips | Build and test against local/staging clusters now | Infra |
| DNS propagation/cutover | Peers cannot bootstrap | Lower TTL 24h before; keep old records until verified | Infra |
| Genesis mismatch | Nodes cannot sync | Deterministic bundle + startup digest guard | Core |
| Faucet drained | Poor onboarding | Per-IP/per-address limits; funded balance alert | Infra |
| One provider again | Repeat outage | Proposed 3 seeds in 3 regions (not ordered); add one non-Hostinger mainnet seed | Infra |
| Audit findings late | Mainnet gate blocked | Track findings daily; freeze scope early | Security |
| Secrets leak | Host compromise | Secret scanning, rotation, least privilege | Security |

## 8. Launch gates (go/no-go)

- [ ] 3/3 seeds healthy for 24h on distinct hosts.
- [ ] Testnet produced blocks for 24h; faucet, RPC and explorer verified.
- [ ] Genesis bundle deterministic and hash recorded.
- [ ] Monitoring and alerts green; on-call rotation defined.
- [ ] Backup restore tested on a clean host.
- [ ] Web/apps/SDK/playground point at the new endpoints.
- [ ] No secrets in git; access token rotated.
- [ ] Mainnet ceremony and freeze checklist signed off.
- [ ] Rollback/incident runbook rehearsed.

## 9. Daily cadence

- 09:00 — 15-minute standup: yesterday, today, blockers.
- 17:00 — demo/status: what is deployed, what is verified, what is blocked.
- Blockers are escalated the same day; no silent carry-over.

## 10. Decisions and open items

### Decided

| # | Decision |
|---|---|
| 1 | Public names: `seed.kovanica.online` for the DNS seeder, `testnet.kovanica.online` and `mainnet.kovanica.online` for bootstrap (3+ A records each). |
| 2 | Testnet: re-genesis from canonical `testnet/chain2/` on chain ID `2`; verified that re-genesis reproduces canonical tag `2-cacc3b6fc60b798b` (no cross-repo tag break). |
| 3 | Cloudflare DNS and the registrar are controlled by Toni. |
| 4 | Audit runs in parallel with launch preparation. Mainnet go/no-go still requires audit findings to be closed or explicitly accepted. |

### Open

1. **Hosting fleet (proposal in §3.2) — NOT decided and NOT ordered.** Toni will
   confirm the provider, fleet size, budget and ordering. Until then no host exists
   and every hostname in §3.2 is a placeholder.
2. **Provider diversity for mainnet.** Add one non-Hostinger seed before mainnet if
   an account/budget allows. Not a testnet blocker.
3. **Term vs monthly billing.** The cost table assumes 24-month terms; confirm the
   renewal budget (~$148/mo for 8 VPS) before ordering.

## Appendix A — Commands to use during the week

```bash
# Local gate
bash scripts/ci-local.sh fmt
bash scripts/ci-local.sh clippy
bash scripts/ci-local.sh test

# Seed reachability
bash scripts/check-dns-seeds.sh --network testnet --min-healthy 2
bash scripts/check-dns-seeds.sh --network testnet --json

# Cluster rehearsal
bash scripts/dress-rehearsal-3node.sh
bash ops/soak/run-soak.sh --duration 10m
bash ops/chaos/hybrid-chaos-suite.sh

# Monitoring
python3 ops/monitoring/validate-monitoring.py
python3 ops/monitoring/check-cluster.py

# Genesis
bash ops/genesis/ceremony.sh
```
