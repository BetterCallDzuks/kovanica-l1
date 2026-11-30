# Kovanica Launch Readiness — 5-Day Plan

**Status:** Draft — decisions from 2026-11-30 incorporated
**Created:** 2026-11-30
**Scope:** Relaunch kovanica-testnet and prepare kovanica-mainnet after losing the
`seed1` VPS (not owned by the project). The replacement VPS is expected online in
about five days.

**Goal:** make the next testnet/mainnet launch reproducible and resilient, with no
single-VPS dependency and no undocumented manual steps.

**Related docs:** `docs/TESTNET-SEED-NODES.md`, `docs/SEED-DNS-AUDIT.md`,
`docs/TESTNET-RESET.md`, `docs/MAINNET-RUNBOOK.md`, `docs/KEY-CEREMONY.md`,
`docs/MAINNET-FREEZE-CHECKLIST.md`, `docs/INFRA-SURFACES.md`,
`docs/VALIDATOR-ONBOARDING.md`, `ops/systemd/README.md`, `ops/testnet/README.md`.

---

## 1. Why this plan exists

The current public testnet depends on one host (`seed1.kovanica.online`). That host
was not owned by the project and is now gone, so the network is down. The same
single-host assumption appears in config examples, docs, release notes and the
seed audit script.

The five-day window is enough to remove that assumption, prepare a repeatable VPS
bootstrap, and rehearse the relaunch before the new host arrives.

## 2. Goals and non-goals

### Goals

- At least **3 seed hosts** for testnet and mainnet, on distinct machines (ideally
  distinct providers), with DNS-only records.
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

1. **No single point of failure.** N+2 seeds, separate providers, DNS-only for P2P.
2. **Infra as code.** No snowflake VPS; every change is in `ops/`.
3. **Config through env files.** No secrets in git; `/etc/kovanica/*.env` is `0600`.
4. **Deterministic artifacts.** Genesis, snapshots and releases have recorded hashes.
5. **Reversible by default.** Every cutover has a rollback step.
6. **Observability before launch.** If it is not monitored, it is not ready.

### DNS scheme (decided)

| Name | Purpose | Records | Proxy |
|---|---|---|---|
| `seed.kovanica.online` | Dynamic DNS seeder zone (RFC 1035), refreshed by the crawler | A records for healthy peers | Grey-cloud only |
| `testnet.kovanica.online` | Canonical public testnet bootstrap | 3+ A records (one per seed host) | Grey-cloud only |
| `mainnet.kovanica.online` | Canonical public mainnet bootstrap | 3+ A records (one per seed host) | Grey-cloud only |

- Peers configure `KOVANICA_BOOTNODES=testnet.kovanica.online:8000` or
  `mainnet.kovanica.online:8000`; the resolver returns every seed IP, so one dead
  seed does not stop bootstrap.
- `KOVANICA_DNS_SEEDS=seed.kovanica.online:8000` stays the discovery fallback.
- Per-host names such as `seed1.testnet.kovanica.online` are optional operational
  labels; peers never need them.
- No `seed1.kovanica.online` public alias. P2P records must never be orange-cloud
  proxied.

---

## 4. Day-by-day plan

### Day 1 — Multi-seed and config hardening

**Objective:** remove `seed1`-only assumptions from code, config, scripts, docs and
release notes; prove the node survives one dead seed.

**Tasks**

- [ ] Inventory all references:
  `rg -n "seed1|seed1-only|single seed|seed2 and seed3" --glob '!target'`.
- [ ] Apply the decided DNS scheme (see §3.1): `testnet.kovanica.online` and
  `mainnet.kovanica.online` each return every seed IP; `seed.kovanica.online`
  remains the DNS seeder zone.
- [ ] Update `config.example.toml` `bootnodes` to
  `testnet.kovanica.online:8000` and document the mainnet equivalent.
- [ ] Update `ops/testnet/seed1.env.example` and `seed3.env.example`; add a
  `seed2.env.example`; set `KOVANICA_BOOTNODES=testnet.kovanica.online:8000`
  and keep `KOVANICA_DNS_SEEDS=seed.kovanica.online:8000`.
- [ ] Update docs that currently claim seed1-only:
  `README.md`, `node/README.md`, `docs/TESTNET-SEED-NODES.md`,
  `docs/SEED-DNS-AUDIT.md`, `docs/MINING.md`, `docs/INFRA-SURFACES.md`,
  `docs/EXPLORER.md`, `docs/AUDIT-SCOPE.md`, `docs/AUDITOR-INVITATION.md`.
- [ ] Update `.github/workflows/release-node.yml` release notes to use
  `testnet.kovanica.online:8000` instead of `seed1.kovanica.online:8000`.
- [ ] Add config validation in the node: empty bootnodes is an error; fewer than
  two resolved seed IPs is a warning; duplicates are rejected.
- [ ] Add a network test that resolves a bootstrap name with 3 A records, makes one
  IP unreachable, and asserts the node still discovers peers/syncs.
- [ ] Extend `scripts/check-dns-seeds.sh`:
  - resolve every A record for `testnet.kovanica.online` (not just one hostname);
  - add `--min-healthy N` (default 2) and exit non-zero when below it;
  - keep `--json` output stable for automation.
- [ ] Update `ops/seed_audit.py` expected seed list.
- [ ] Update `kovanica-web` and `kovanica-apps` defaults only after the canonical
  names are fixed (see cross-repo table).

**Acceptance**

- `cargo test -p kovanica-network` (and the new failover test) passes.
- `bash scripts/check-dns-seeds.sh --network testnet --min-healthy 2` exits 0 with
  at least two healthy IPs and non-zero with fewer.
- No remaining `seed1-only` / `single seed` claims in current docs.
- A node starts and syncs when one of the three resolved seed IPs is unreachable.

### Day 2 — VPS provisioning and services

**Objective:** a fresh Ubuntu 24.04 host becomes a production-ready Kovanica host
with one command, repeatably.

**Tasks**

- [ ] Add `ops/provision/`:
  - `README.md` (preconditions, DNS, secrets, rollback);
  - `cloud-init.yaml` (user, SSH keys, packages, unattended upgrades);
  - `ansible/playbook.yml` plus roles `common`, `kovanica`, `nginx`, `certbot`,
    `monitoring`, `backup`.
- [ ] `common`: non-root sudo user, SSH hardening, UFW, fail2ban, chrony,
  unattended-upgrades, sysctl, log rotation.
- [ ] `kovanica`: install release binary + checksum, create `/etc/kovanica`,
  `/var/lib/kovanica*`, install `ops/systemd/*`, render env files with `0600`.
- [ ] Add missing units if confirmed missing: `kovanica-rpc.service`,
  `kovanica-indexer.service`, `kovanica-web.service` (or document how they run).
- [ ] Nginx/certbot: web, explorer, RPC, faucet. P2P stays direct TCP 8000 and is
  never proxied by Cloudflare.
- [ ] DNS (owner: Toni, Cloudflare): create/update grey-cloud records for
  `testnet.kovanica.online` and `mainnet.kovanica.online` (3+ A records each) and
  the `seed.kovanica.online` seeder zone; TTL 300, proxy disabled.
- [ ] Monitoring: node_exporter, Prometheus, blackbox probes, existing dashboards
  and alert rules from `ops/monitoring/`; validate with
  `python3 ops/monitoring/validate-monitoring.py`.
- [ ] Backups: daily `/var/lib/kovanica*` + `/etc/kovanica` snapshot, off-host
  target, retention, restore script.
- [ ] Firewall: expose only 22/80/443 and 8000; RPC bound to loopback.

**Acceptance**

- Running the playbook twice produces no unexpected changes (idempotent).
- Reboot survives; all units active; health endpoints answer.
- Port scan shows only the intended ports.
- Restore drill on a clean VM brings a node back from backup.

### Day 3 — Testnet relaunch

**Objective:** a new public testnet on three seeds, with faucet, RPC, explorer and
snapshot verified.

**Tasks**

- [ ] Re-genesis with a new network tag (decided); keep chain ID `2` unless the
  genesis change requires otherwise. Record the tag in `docs/TESTNET-RESET.md`.
- [ ] Generate the genesis bundle deterministically; record SHA256 in
  `docs/TESTNET-RESET.md` and in the release notes.
- [ ] Generate P2P keys on each host with `ops/testnet/gen-p2p-key.sh`; back up
  offline; never commit.
- [ ] Provision three seeds on distinct hosts; grey-cloud DNS, TTL 300.
- [ ] Fund the faucet and verify per-IP/per-address limits.
- [ ] Create and publish a state snapshot; verify lightnode sync from it.
- [ ] Update `docs/TESTNET-SEED-NODES.md`, `docs/SEED-DNS-AUDIT.md`,
  `docs/INFRA-SURFACES.md` and the web/apps endpoint config.
- [ ] Bring up explorer, public RPC and status page against the new chain.

**Acceptance**

- 3/3 seeds healthy; chain produces blocks for 24h without intervention.
- Killing/restarting one seed does not stall the network.
- Faucet dispenses; explorer shows blocks; lightnode syncs from snapshot.
- `scripts/dress-rehearsal-3node.sh`, soak and chaos suites pass.

### Day 4 — Mainnet readiness

**Objective:** mainnet can launch with the same resilience, not a new single VPS.

**Tasks**

- [ ] Dry-run the key ceremony with `ops/genesis/ceremony.sh` and
  `docs/KEY-CEREMONY.md`; record participants and outputs.
- [ ] Freeze and verify the deterministic genesis hash; publish the bundle.
- [ ] Produce release artifacts with checksums/signatures; verify a clean-host
  install from the artifacts only.
- [ ] Confirm mainnet seed hosting (open decision #3). Proposal: three small VPS
  (2 vCPU / 4 GB / 80 GB, static IPv4, TCP 8000) on three providers/regions, e.g.
  Hetzner (DE), Contabo or OVH (EU), Vultr or DigitalOcean (EU/US). DNS-only.
- [ ] Provision 3+ mainnet seeds across providers; DNS-only; monitoring and
  backups applied.
- [ ] Walk `docs/MAINNET-FREEZE-CHECKLIST.md` and close open items.
- [ ] Onboard 15–20 bootstrap operators using `docs/VALIDATOR-ONBOARDING.md`.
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
- [ ] Run `gitleaks`, `cargo audit` and `cargo deny` before launch.
- [ ] Publish release checksums/signatures and verify them on install.

## 7. Risk register

| Risk | Impact | Mitigation | Owner |
|---|---|---|---|
| New VPS arrives late | Launch slips | Build and test against local/staging clusters now | Infra |
| DNS propagation/cutover | Peers cannot bootstrap | Lower TTL 24h before; keep old records until verified | Infra |
| Genesis mismatch | Nodes cannot sync | Deterministic bundle + startup digest guard | Core |
| Faucet drained | Poor onboarding | Per-IP/per-address limits; funded balance alert | Infra |
| One provider again | Repeat outage | 3+ seeds on distinct providers | Infra |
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
| 2 | Testnet: re-genesis with a new network tag. Keep chain ID `2` unless the genesis change requires otherwise. |
| 3 | Cloudflare DNS and the registrar are controlled by Toni. |
| 4 | Audit runs in parallel with launch preparation. Mainnet go/no-go still requires audit findings to be closed or explicitly accepted. |

### Open

1. **Mainnet seed hosting (where the three bootstrap servers physically run).**
   This is not about code: it is the provider and region for each mainnet seed.
   If all seeds are on one provider or in one region, that provider/region outage
   removes the bootstrap path for everyone.
   Proposal: three small VPS (2 vCPU / 4 GB / 80 GB, static IPv4, TCP 8000) on
   three different providers/regions, e.g. Hetzner (DE), Contabo or OVH (EU),
   Vultr or DigitalOcean (EU/US).
   Needed from Toni: which provider accounts already exist, monthly budget, and
   preferred regions.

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
