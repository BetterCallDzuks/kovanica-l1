# Running a Kovanica node

Prebuilt `kovanica-node` binaries for Linux (x86_64, aarch64) and a genesis
bundle per network are published as GitHub releases by
`.github/workflows/release-node.yml`. Tag naming: `v<version>-node`.

One binary serves every network; a network is chosen by its `chain_id` and its
genesis bundle, not by a separate build.

| `--chain-id` | Network                     | Registry name       |
|--------------|-----------------------------|---------------------|
| `1`          | kovanica-mainnet (chain ID 1) | `MAINNET`         |
| `2`          | kovanica-testnet (chain ID 2) (default) | `TESTNET` |
| `3`          | kovanica-devnet (chain ID 3)  | `DEVNET`          |
| `1337`       | local (chain ID 1337)       | `LOCAL`             |

Chain 4 (`TESTNET_V2`) is **retired** and no longer registered: a binary built
from current `main` refuses to start on it. See
`docs/dev/CANONICAL-TESTNET-2.md`.

## Install (kovanica-testnet, release `v1.0.3-node`)

The default installer downloads `v1.0.3-node`, writes a bootnode of
`seed.testnet.kovanica.online:8000` (DNS name only; every A record is used), and refuses to finish unless
`kovanica-node network-tag` prints `2-cacc3b6fc60b798b`.

```sh
curl -fsSL https://kovanica.online/download/install.sh | sh
```

The installer:

1. detects the architecture and downloads
   `kovanica-node-<arch>-linux.tar.gz` plus the network's genesis bundle
   (`kovanica-{mainnet,testnet,devnet}-genesis.tar.gz` for chains 1/2/3 by default), verifying both
   against the published `SHA256SUMS`;
2. installs the binary (default `/usr/local/bin/kovanica-node`);
3. copies the genesis bundle into the data directory (default
   `/var/lib/kovanica`), refusing a data directory that already holds chain
   data;
4. writes a non-validating config (`/etc/kovanica/kovanica.toml`) with
   `seed.testnet.kovanica.online:8000` as the bootnode (DNS name only; every A
   record becomes a bootstrap peer) and RPC bound to loopback;
5. runs `kovanica-node --check-config` and `kovanica-node network-tag` against
   that candidate config and **refuses to continue** on a mismatch, before the
   config is moved into place;
6. on systemd hosts, installs and starts `kovanica-node.service` as the
   `kovanica` system user.

Useful options: `--chain-id <id>`, `--bundle-asset <name>`,
`--expected-tag <tag>`, `--no-service`, `--data-dir <dir>`, `--prefix <dir>`,
`--version <v>`, `--skip-tag-check`, `--uninstall`, `--help`.
Without root it installs under `$HOME/.local` and `$HOME/.kovanica` and does
not touch systemd.

## Why the tag check matters

Every node on a network must share the same chain id and genesis file set; the
network tag (`<chain_id>-<16 hex of the genesis config digest>`) is mixed into
all libp2p protocol ids and gossip topics. A node with a different tag silently
has no peers. See `docs/TESTNET-RESET.md`.

The installer takes the expected tag from, in order:

1. `--expected-tag` (or `KOVANICA_EXPECTED_TAG`);
2. on kovanica-testnet, the built-in pin `2-cacc3b6fc60b798b`;
3. an `expected-tag` file inside the checksum-verified bundle.

A bundle `expected-tag` that disagrees with the pin is refused. If none of
the three exists it **fails closed**. `--skip-tag-check` is the explicit
opt-out; the node still prints its tag. `--version` and
`KOVANICA_RELEASE_BASE` still override the download.

## Cutting a genesis bundle

Do not build the bundle by hand. The node binary writes the archive, the
checksums and the expected tag in one step:

```sh
kovanica-node genesis-bundle --chain-id 2 --source <genesis-dir>
```

`--source` may only contain genesis files (`genesis_validators.toml`,
`founder_premine.hex`, `funded_accounts.toml`, `validators.json`); anything
else — a signing key, a keystore, a config — is refused, so it cannot be
published by accident. The output
`kovanica-{mainnet,testnet,devnet}-genesis.tar.gz` (for chains 1/2/3, `--out` to change it) carries a
`SHA256SUMS` over the genesis files and an `expected-tag`, and is
byte-identical across rebuilds. Attach it to the `v<version>-node` release
next to the binaries. Details and the refusal rules: `docs/TESTNET-RESET.md`.

### Verified chain-2 (`kovanica-testnet`) genesis bundle (`P3-2` / `P4-5`)

**Status: prepared & verified (approved by Toni 2026-11-17).** The deterministic chain-2 genesis bundle has been cut from `testnet/chain2/` and verified:

- **Command used to cut the bundle:**

  ```sh
  kovanica-node genesis-bundle --chain-id 2 --source testnet/chain2 --out /tmp/kovanica-testnet-genesis.tar.gz
  ```

- **Verified bundle metadata:**
  - **Archive path:** `/tmp/kovanica-testnet-genesis.tar.gz` (`747` bytes)
  - **Archive SHA256:** `a2c5ed9213a25cd3ed2ca99a1db80dc8d9403856d27e0f84916d3e253ddaebee`
  - **Embedded `expected-tag`:** `2-cacc3b6fc60b798b`
  - **Embedded `SHA256SUMS`:**
    ```text
    045c9dd35fe36885c8645161e66dbb7f8d2c28a0f46246a60a4d015efa005da1  founder_premine.hex
    4539046b94ea6cab2dfabdafd1900c91474f6aa9e94353ab201fbfac74994098  funded_accounts.toml
    db73084691683004c040897607cdb2f689aa5976ca6c09bf8226efffd87238d0  genesis_validators.toml
    ```

- **Command to attach the bundle to `v1.0.3-node`:**

  ```sh
  gh release upload v1.0.3-node /tmp/kovanica-testnet-genesis.tar.gz
  ```

## State sync: full-state commitment is activated at round 500 000

A node installed by this script starts at height 0 with the network's genesis
file set and bootstraps from the chunked state snapshot served by its peers.
Sealed headers produced **below** `STATE_COMMITMENT_ACTIVE_FROM_ROUND` are
account-only, because the constant was `u64::MAX` when those blocks were
produced, while `snapshot_committed_root()` always recomputes the full-state
root that includes the reserved `AUX_STATE_LEAF_ADDRESS` leaf. The two can
never be equal, so `import_verified_snapshot()` fails closed with:

```
rejected state snapshot ... sealed header state_root ... != full-state
commitment ... recomputed from the snapshot accounts, contracts and staking
```

That check must not be weakened: without it a peer could forge staking and
contract rows while every signature still verifies. Instead it is replaced by
an explicit activation and a clear refusal reason:

- `STATE_COMMITMENT_ACTIVE_FROM_ROUND` is **500 000** (about five days of
  committed leaders at 12 s each). Every sealed header produced at or above
  that leader round commits to the full state, so snapshots from those heights
  import normally.
- Below it, the importer refuses the snapshot up front with
  `... predates the full-state commitment (active from round 500000, chain <id>)`
  instead of a root mismatch. Nothing is applied.

**Before round 500 000 every block-authoring node must run a build that
contains the activation constant** (v0.2.0-node or later). A node that signs a
header at or above the activation round with an older build would seal an
account-only root that newer nodes reject; a mixed fleet would therefore stall
state sync again. Roll the binary out with the usual canary-first procedure;
each node logs the activation round at startup
(`state_commitment_active_from_round=...`), so check that line on every node
before the round arrives.

Snapshots taken below the activation round remain valid for peers that already
hold the state: the refusal only affects *imports*, so a node that was running
before the activation keeps producing blocks. A brand-new node can join once a
sealed header at or above the activation round exists (and the serving peer's
snapshot is at least that new).

## Block-author identities & mining

kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) have no validator committee and no stake in consensus: blocks come from Hybrid PoW + GHOSTDAG mining. The installer never generates or handles validator keys — it produces a read-only full node. Mining setup is documented in [`docs/MINING.md`](../docs/MINING.md); staking operations are refused fail-closed on hybrid networks (#233).

## Faucet (chain 2)

The faucet is a separate process (`kovanica-faucet`, shipped in the same image) that signs
transfers from its own keystore. After a re-genesis it can be healthy and still unable to
dispense: `funded_accounts.toml` is a genesis input, so a top-up is an ordinary transfer from
an already-funded account, not a genesis edit. Procedure, preconditions and the current
blocked status: [`docs/FAUCET-FUNDING.md`](../docs/FAUCET-FUNDING.md).

## Cutting a release

```sh
git tag -a v1.0.3-node <merge SHA> -m "kovanica-node 1.0.0 (kovanica-testnet)"
git push origin v1.0.3-node
```

The workflow builds both architectures, fails unless `network-tag` prints
`2-cacc3b6fc60b798b`, and on a tag publishes the tarballs, the
kovanica-testnet genesis bundle and `SHA256SUMS`. `workflow_dispatch` builds
the same artifacts and does not publish. The installer defaults to
`VERSION=1.0.3` and pins that network tag. Earlier tags `v0.1.0-node`,
`v0.2.0-node` and `v1.0.3-node` stay where they are.

> The release workflow cuts the kovanica-testnet bundle from `testnet/chain2/`
> with `kovanica-node genesis-bundle --chain-id 2` and requires the computed
> network tag to be `2-cacc3b6fc60b798b`.
