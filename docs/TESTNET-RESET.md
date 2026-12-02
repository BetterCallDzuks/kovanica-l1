# Testnet reset procedure

> This codebase has **no `reset` subcommand and no `KOVANICA_ALLOW_RESET`
> switch**. A reset is performed by stopping the node, wiping its data
> directory, and starting a build again. There is nothing to "apply": a fresh
> `KOVANICA_DATA_DIR` starts a fresh chain under whatever rules the running
> binary enforces.

## What a reset does and does not do

A reset changes the live mesh only when **every** seed/validator in the mesh is
rebuilt from the same commit and started again together. Restarting a single
node on a rebuilt binary while the others keep running splits that node from
the mesh.

- Chain height, balances, and the mempool are gone — the new chain starts at
  genesis.
- Consensus follows the running binary's rules. Ordering is scoped GHOSTDAG
  (`GHOSTDAG_K = 5`), and each committed block mints the block reward to its
  author. If no light nodes are bonded, the light escrow share returns to the
  contributing miners.

## Procedure

1. **Agree and freeze.** Pick the commit that the whole mesh will run. Note
   the chain id and genesis inputs; a reset with mismatched genesis inputs
   will not converge.
2. **Stop every node in the mesh.** The running process keeps
   `consensus.redb` / `state.redb` open even if you delete them on disk, so
   the process must be stopped before the wipe.
3. **Wipe the data directory on every node.** The data directory is whatever
   `data_dir` in the config points at (`./data` by default), overridable with
   the `KOVANICA_DATA_DIR` environment variable. Delete that directory (it
   holds `consensus.redb` and `state.redb`). Some older scripts still spell the
   variable `KOVANICA_DATA`; the node reads **`KOVANICA_DATA_DIR`**.
4. **Deploy the frozen build to every node** (same binary, same commit).
5. **Start them together**, with matching bootnodes
   (`KOVANICA_BOOTNODES`, or `bootnodes` in the config; default P2P listen is
   `0.0.0.0:8000`).
6. **Verify convergence** — compare the `network_tag` startup line (see
   below) and then head height / digest across all nodes before re-opening
   the mesh to public traffic.

## One byte-identical genesis bundle per network for every node

Since #87, every libp2p protocol id and gossip topic carries the node's
**network tag**: `<chain_id>-<first 16 hex chars of the genesis config
digest>`. Examples are `/kovanica/<tag>/block-sync/1.1.0` and
`kovanica/<tag>/votes`. A peer that advertises another tag is disconnected at
identify. Two nodes whose genesis inputs differ in a single byte therefore
**never talk to each other**. The node logs no error for this; it simply has
no peers on the right tag.

The digest (`genesis_config_digest`) covers:

- the canonical genesis block digest, which comes from the binary, so every
  node must run the **same binary** (same commit, same `sha256sum` of
  `kovanica-node`) — a different build can change the tag with the files
  untouched;
- `chain_id` — every node must be configured with the same value;
- the treasury address;
- these files in the data directory, where present: `validators.json`,
  `founder_premine.hex`, `funded_accounts.toml`, and
  `genesis_validators.toml`.

The treasury address is `treasury_address` in the config file, or
`KOVANICA_TREASURY_ADDRESS` when that variable is set (the variable wins).
If neither is set, the **all-zero address** is what enters the digest. Two
nodes that disagree about the treasury, including one of them leaving it
unset, get different tags.

**Every** node on a network needs the **same chain id, the same binary and the
same file set**, byte for byte: validators, seeds, RPC nodes, the explorer
backend and the faucet. A file that is missing on one node and present on
another changes the tag, even when the operator treats that file as optional.
Do not let each operator re-type or regenerate files.

### Check the bundle before the first start

Coordinators publish two things with the bundle: a `SHA256SUMS` file and the
expected network tag. Each network's bundle is cut from its canonical source in
this repository and shipped twice:

- in the repository (the canonical bytes, with the expected sha256 sums),
- as `kovanica-chain<chain-id>-genesis.tar.gz` on the `v<version>-node` GitHub
  release, next to the prebuilt binaries and the same `SHA256SUMS`. The bundle
  also carries an `expected-tag` file, which is what
  `node/scripts/install.sh` compares against.

kovanica-testnet (chain ID 2) (the canonical hybrid public testnet) is the target network; chain ID 4
(`testnet/chain4/`) is retired and its bundle is no longer a valid install
target. The canonical `v0.3.0-node` release is published on
`BetterCallDzuks/kovanica-l1` (tag `v0.3.0-node`, commit `04d8984`) with the
following verified checksums:

- **Network tag:** `2-24cdb5fadd98b207`
- `kovanica-testnet-genesis.tar.gz` — `5857c83e1eb911bf30f890079e18370c5dc74986580303795fd2d173c2296377`
- `kovanica-node-x86_64-linux.tar.gz` — `2884581ec663da35ce5481292f8ad20ca6fa787df907e1468eb9479f52e59cf8`
- `kovanica-node-aarch64-linux.tar.gz` — `ee32f7d43ec3ef3a1b12e971a4536edde52e71ab4549fe3eee115893565a5458`

Do not invent another host for it, and do not re-generate the files.

### Cut the bundle with the node binary

Never assemble the archive by hand: cut it from the directory that holds the
genesis files, with the same binary the network runs.

```sh
kovanica-node genesis-bundle --chain-id 2 --source <genesis-dir>
```

`--source` must hold only genesis files: `genesis_validators.toml` is required,
`founder_premine.hex`, `funded_accounts.toml` and `validators.json` are
included when present. The command refuses every other entry, so a key, a
keystore or `config.toml` in that directory is an error instead of a silent
omission — a bundle is published, and nothing else from an operator directory
may end up in it. It also refuses an unregistered chain id, a
`genesis_validators.toml` whose `chain_id` disagrees with `--chain-id`, and
`funded_accounts.toml` on mainnet (chain 1) (kovanica-mainnet (chain ID 1)), where that file is forbidden and
must not appear in the checksum list either.

The output is `kovanica-chain<chain-id>-genesis.tar.gz` (`--out <file>` to
choose another path). It contains the genesis files, a `SHA256SUMS` over
exactly those files, and an `expected-tag` file that `node/scripts/install.sh`
compares a joining node against. The archive is deterministic: sorted entries,
fixed tar metadata (mode 0644, uid/gid 0, mtime 0) and an uncompressed deflate
stream, so the same files produce the same bytes on every machine regardless
of the host's zlib. Rebuilding a published bundle is therefore a valid check —
a difference means the input files differ.

The tag is computed from the files and `--chain-id` only. `KOVANICA_*`
overrides are ignored, so the command cannot certify a tag that exists only in
one operator's environment; a node that does set them computes a different
tag, which is exactly what the published `expected-tag` catches.

`--force` overwrites an existing archive. The archive is written to a
temporary file and renamed into place, so an interrupted run never leaves a
truncated file that already looks published.

Attaching `kovanica-chain<chain-id>-genesis.tar.gz` to the `v<version>-node`
release is a separate ops step.

On each node, after the files are copied into the data directory and before
the first start:

```sh
sha256sum -c SHA256SUMS
```

`sha256sum -c` exits non-zero if a listed file differs or is missing. Then
print the tag without starting the node (this does not open the database or
the network):

```sh
kovanica-node network-tag --config kovanica.toml
```

That command reads the same config, the same `KOVANICA_CHAIN_ID` /
`KOVANICA_TREASURY_ADDRESS` / `KOVANICA_DATA_DIR` overrides, and the same
files the node will hash. The printed line must equal the published tag.

A running node also returns the tag on the read-only `kovanica_syncStatus`
method as `networkTag`, and logs it at `info` on startup:

```
network identity: peers must share this tag  chain_id=<id> network_tag=<id>-<16 hex>
```

Before opening the mesh, compare that line (or `networkTag`, or
`network-tag`) on every node. A node with a different tag has a different
bundle, chain id, treasury or binary. Fix the inputs, wipe the data
directory, and restart. Do not use the genesis-mismatch override.

## Genesis digest guard (startup behaviour)

The node persists a digest of its genesis configuration in the data directory
on first start. On later starts it recomputes that digest and compares it with
the persisted value:

- **match** — startup proceeds normally;
- **mismatch** — startup **refuses** with a clear error naming the genesis
  mismatch, because it means the data directory was created for a different
  genesis than the one now configured (a silent start would fork);
- an **override environment variable** exists to force startup past the
  mismatch. Do not set it on a live mesh: it defeats exactly the guard that
  stops two nodes from running diverged genesis state. It is only for a
  deliberate single-node migration;
- **no persisted digest but chain state present** — startup **refuses**, with
  or without the override. Genesis writes the digest together with the state,
  so such a data directory predates the #81 format change and cannot
  be migrated. Wipe it (step 3).

If you see the mismatch error after a legitimate reset, the fix is the wipe in
step 3 — not the override.

## Historical note (2026-10-14)

The note this document replaced described a live mesh where the running
process was still an older `/usr/local/bin/kovanica-node` while
`consensus.redb` and `state.redb` had already been deleted from disk, and
where `seed3` was still on the older build. It correctly observed
that `KOVANICA_ALLOW_RESET=0` does nothing — there is no such switch in this
codebase. The correct remedy was, and remains, the manual procedure above:
stop all nodes, wipe the data directories, deploy one build everywhere, start
together.

---

# Testnet-reset activation plan (gated hardening flags)

> **Superseded in part (ADR 0003, 2026-11-05).** This plan was written before
> the hybrid PoW migration. Consensus is now Hybrid PoW + GHOSTDAG with **no
> stake and no VRF leader election**, so the VRF items below no longer apply;
> the `*_ACTIVE_FROM_ROUND` gates are now `0` in tree (P4-6, 2026-11-17), so the
> next reset activates them without any code change; the live mesh still runs
> the pre-flip build and therefore sees them as inert. The reset
> procedure itself is still valid.

This section is an operator runbook for the **next testnet genesis reset**.
It activates the hardening gates on the live mesh: the tree already ships
them at `0` (P4-6, 2026-11-17), so the reset is the step that puts a
pre-flip mesh on the new rules. It does **not** fork the live network today and does **not**
change any numeric tokenomics.

## 1. Preconditions

- Every node runs a build that contains:
  - fee host-call charging (`GAS_HARDENING_ACTIVE_FROM_ROUND` path),
  - `kovanica-params` (single source of truth for constants),
  - VRF C1 leader determinism (this change),
  - gate support (`*_ACTIVE_FROM_ROUND`).
- Indexer / SDK / CLI / wallet builds are compatible with the reset commit:
  - indexer queries bounded as on main,
  - SDK entry-point list includes AMM pool entry points,
  - CLI `network-tag`, `check-config` work.
- Data dirs backed up (tar of `KOVANICA_DATA_DIR`) on every node before wipe.
- All nodes stopped before wiping (consensus.redb / state.redb are held open).

## 2. Genesis ceremony steps

1. Pick the frozen commit; record `sha256sum kovanica-node`.
2. Rotate validator keys only if planned; otherwise reuse. Ensure each
   validator's `vrf_public_key` is populated in `genesis_validators.toml`
   (pre-hybrid requirement for a VRF leader schedule; **not applicable under
   ADR 0003**).
3. Set `chain_id` (testnet = 2) and treasury address consistently.
4. Wipe every data dir, deploy the bundle (`validators.json`,
   `founder_premine.hex`, `funded_accounts.toml`, `genesis_validators.toml`),
   verify `sha256sum -c SHA256SUMS` and `kovanica-node network-tag`.
5. Constants that flip from `u64::MAX` to `0` on the new genesis:
   - `GAS_HARDENING_ACTIVE_FROM_ROUND` → `0`
   - `CONTRACT_HARDENING_ACTIVE_FROM_ROUND` → `0`
   - `SIZE_LIMITS_ACTIVE_FROM_ROUND` → `0`
   - `SLASHING_ACTIVE_FROM_ROUND` → `0`
   (These are activation-round constants in `kovanica-params`; the live mesh
   keeps the pre-flip build's inert behavior until the reset, even though the
   tree now ships them at `0`.)

## 3. Activation matrix

| Flag | Current (live) | Post-reset | Behavior that turns on |
|------|----------------|------------|------------------------|
| `GAS_HARDENING_ACTIVE_FROM_ROUND` | `u64::MAX` | `0` | Host-call gas charging on every call; block gas budget enforcement |
| `CONTRACT_HARDENING_ACTIVE_FROM_ROUND` | `u64::MAX` | `0` | Invalid deploy / non-entry WASM calls rejected; contract hardening checks |
| `SIZE_LIMITS_ACTIVE_FROM_ROUND` | `u64::MAX` | `0` | Block/tx size limits enforced |
| `SLASHING_ACTIVE_FROM_ROUND` | `u64::MAX` | `0` | Slashing evidence path (legacy committee path; not applicable to hybrid chains 1/2) |
| VRF keys in `genesis_validators.toml` | optional/null | n/a under ADR 0003 | *(was: VRF leader schedule live from genesis)* |

## 4. Verification

- Host-call gas: submit a contract call; confirm fee deducted and receipt
  shows charged host-call gas (not zero).
- Invalid deploy / non-entry: deploy malformed or call a non-entry function;
  expect rejection.
- Size limits: submit an oversized tx/block; expect rejection at the gate.
- Slashing *(legacy committee path; not applicable under ADR 0003)*: submit evidence tx; confirm validator jailed and not paid.
- VRF leader schedule *(pre-hybrid; skip under ADR 0003)*: restart a validator;
  confirm `scheduled_leader_for_round` and committed leader sequence identical
  before/after restart; compare across nodes.

## 5. Rollback / failure

- "Abort reset" means: stop all nodes, wipe data dirs again, redeploy the
  previous bundle/binary, restart. Valid only before the new genesis is
  shared beyond the operator set.
- Once the new genesis is shared (validators started, tag published), it is
  non-rollbackable: chain state, balances, and history on the new chain are
  authoritative. Do not attempt to reuse old data dirs.
- A single node that fails to converge must be wiped and restarted from the
  bundle; do not use genesis-mismatch overrides on the live mesh.

## 6. Out of scope

- Mainnet freeze (handled by `docs/MAINNET-FREEZE-CHECKLIST.md`).
- Changing numeric tokenomics (locked).
