# Kovanica host provisioning (Day 2)

> **Status: skeleton only.** No host has been ordered and no fleet is live. This
> directory documents the target provisioning flow so it can be reviewed and
> tested before any VPS exists. See `docs/LAUNCH-READINESS-5D.md` §3.2 for the
> hosting proposal (not decided, not ordered).

## Goal

A fresh Ubuntu 24.04 host becomes a production-ready Kovanica host with one
command, repeatably, and a second run produces no unexpected changes.

## Preconditions

- Ubuntu 24.04 LTS (x86_64 or aarch64).
- Root or sudo access for the initial bootstrap.
- DNS records are **not** required for provisioning; they are created by the
  owner (Toni, Cloudflare) afterwards (see "DNS" below).
- The release binary and its `SHA256SUMS` are published (see
  `.github/workflows/release-node.yml`).

## Secrets

- Secrets never live in this repository.
- Real inventories, SSH keys, RPC bearer tokens and keystore passphrases go in a
  separate, untracked vault file (e.g. `ops/provision/inventory.vault.yml`,
  gitignored) or in the operator's password manager.
- `ops/provision/inventory.yml.example` is a template only.

## DNS (owner: Toni, Cloudflare)

After the fleet is ordered, create **grey-cloud (DNS-only)** records:

- `testnet.kovanica.online` → 3+ A records, one per seed host, TTL 300.
- `mainnet.kovanica.online` → 3+ A records, one per seed host, TTL 300.
- `seed.kovanica.online` → dynamic seeder zone, TTL 60.
- Never orange-cloud proxy port 8000.

The final P2P names are still subject to the naming-conflict decision in
`docs/LAUNCH-READINESS-5D.md` §3.1; if the bare names stay web surfaces, use
`seed.testnet.kovanica.online` / `seed.mainnet.kovanica.online` instead.

## Fleet inventory

Encoding the Phase 1 fleet in `inventory.yml` happens **only when §3.2 is
approved**. Until then, `inventory.yml.example` stays empty.

## Rollback

- Provisioning is additive: it installs packages, units and files but does not
  wipe data directories.
- To roll back a host, remove the installed units (`systemctl disable --now
  kovanica-*`), delete `/etc/kovanica` and `/var/lib/kovanica*`, and revert the
  DNS change.
- Data directories are never wiped by provisioning; a wipe is an explicit,
  separate operator action.

## Idempotency

- Every task must be safe to run twice.
- The acceptance gate is: a second run reports zero changes.
