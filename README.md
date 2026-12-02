# kovanica-l1 — Kovanica (KVNC)

A clean, from-scratch Rust Layer-1 blockchain implementing **Hybrid PoW + GHOSTDAG** consensus (`KovanicaHash`, `K=5`, `4s` target block time), account-based state, deterministic **Wasmi** WebAssembly smart contracts, and a native light-client and decentralized communications stack.

> [!IMPORTANT]
> **Protocol Status & Frozen Canonical Identity:**
> - **Status:** Mainnet Release Candidate / Freeze (`v1.0.0-mainnet`, launching `1.1.2027`). Not yet audited by an external security firm — do not use with real value.
> - **Canonical Tags:** Mainnet (Chain `1`) `1-f35df34c92001436` · Testnet (Chain `2`, live `v0.3.0-node`) `2-24cdb5fadd98b207` · Devnet (Chain `3`) local/dev only.
> - **Binding Rules:** All frozen tokenomics parameters, consensus constants, and agent boundaries are binding per [`AGENTS.md`](AGENTS.md) and [`docs/AGENT-RULES.md`](docs/AGENT-RULES.md).

---

<a id="adresni-format-kanonski"></a>
### Project & Address Identity
- **Network Name:** **Kovanica**
- **Native Coin Ticker:** **KVNC** (9 decimals: `1 KVNC = 1_000_000_000 atoms`, legacy alias `KUNA`)
- **Codebase / Namespace Prefix:** `kovanica` (`crates/kovanica-*`, `KOVANICA_*`, `@kovanica/*`)
- **Canonical Address Format (PRO-21):** Exactly 64 characters:
  ```text
  kvnc + 57 base32 characters + dag
  ```
  The 57 characters encode the 32-byte Ed25519 public key (256 bits) concatenated with the first 29 bits of its BLAKE3 hash MSB-first (`256 + 29 = 285 bits = 57 base32 chars` using the BIP-173 bech32 lowercase alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l`, unpadded).
  - `FromStr for Address` strictly enforces the 64-character base32 form.
  - Legacy hex formats (`kvnc<72hex>dag` and bare/`0x` 64-hex keys) are supported **only** on kovanica-devnet (chain ID 3); strictly rejected on kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2).
  - kovanica-mainnet (chain ID 1), kovanica-testnet (chain ID 2), and all other chain IDs strictly reject legacy formats (`legacy_address_allowed = false`).
  - **Rule:** The native coin ticker is **KVNC** (renamed from KUNA per Toni 2026-11-05 lock). Remaining KVNC crypto tags and address prefix `kvnc…dag` align with the KVNC ticker.

---

## 1. Core Architecture

Kovanica is engineered from scratch in Rust for high throughput and predictable low latency, designed to run comfortably on standard 2–4 GB RAM virtual servers:

1. **Hybrid PoW + GHOSTDAG Consensus:**
   - Pure **Hybrid PoW + GHOSTDAG** consensus architecture (per Toni 2026-11-05 lock; **NO stake for consensus**; stake/delegate/unstake/claim/commission are refused fail-closed per #233).
   - There are **no validators and no validator committee** in the kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) consensus. The `[[validator]]` table in a genesis file lists **bootstrap identities** (seed node keys); the table name is leftover format, not a consensus role.
   - Target block duration: `4,000 ms` (4 s) (`TARGET_BLOCK_MS = 4000`), GHOSTDAG parameter $K=5$ (`GHOSTDAG_K = 5`).
   - PoW algorithm: **KovanicaHash** (BLAKE3 + 2 MiB memory mix; formal external security audit required before mainnet activation).
   - Dynamic Difficulty Adjustment (DAA): easiest target `0x1f00_ffff` on kovanica-mainnet (chain ID 1); easiest target `0x1f7f_ffff`, hardest target `0x1e00_ffff` on kovanica-testnet (chain ID 2) and kovanica-devnet (chain ID 3) (#242).
   - GHOSTDAG sub-DAG topological sort for transactions; uncoloured (non-blue) blocks are safely recycled back to the mempool without transaction loss.
   - Legacy Mysticeti wave parameters (`WAVE_LENGTH = 3`, 12 s commit cycle) remain preserved in tree behind feature flags.
2. **Account Model & Staking:**
   - Account-based ledger tracking nonces, balances, contract storage, and legacy staking state.
   - Staking parameters (legacy / non-consensus under hybrid, retained for the retired Mysticeti path only): minimum self-stake of **50,000 KVNC** (`MIN_VALIDATOR_STAKE`), minimum delegation of **50,000 KVNC** (`MIN_DELEGATION`), and the old committee sizing. None of these selects block producers on kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2). Staking operations return Err and are rejected fail-closed on hybrid networks (#233).
   - Legacy: deterministic committee epoch rotation every **8 hours** (`EPOCH_ROUNDS = 7,200` DAG rounds = `EPOCH_LEADER_HEIGHTS = 2,400` committed leader heights).
   - Legacy: stake unbonding cooldown of **100,000 committed leader blocks** ($\approx 13.9$ days at 12 s/leader).
   - Legacy: evidence-based slashing (RFC-010) with a fixed 500 bps (5%) penalty and 7,200 committed leader heights jail (`JAIL_ROUNDS = 7,200`, $\approx 1$ day = 3 epochs). `SLASHING_ACTIVE_FROM_ROUND = 0` since P4-6 (active from genesis), but hybrid networks have no staking validator set, so no slash can fire.
3. **Execution & WebAssembly Runtime:**
   - Deterministic smart contract sandbox powered by **Wasmi** (v0.40) with instruction-level fuel metering, strict memory paging limits (256 pages = 16 MiB, `DEFAULT_CONTRACT_MEMORY_PAGES = 256`), and isolated host call ABI (`Host` trait).
   - Native built-in contracts with shared execution semantics: **HTLC** (hash time-locked swaps), **Vault** (linear/cliff vesting), **Multisig** ($M$-of-$N$ threshold multi-signature), **Token** (fungible token standard), and **Name Registry** (RFC-008 decentralized comms naming).
4. **P2P Networking & Storage:**
   - Built on `libp2p` with TCP, Noise transport encryption, Yamux multiplexing, Kademlia routing, and Gossipsub message propagation with peer scoring.
   - Embedded storage using **redb** with dedicated tables for blocks, DAG state, transactions, receipts, and consensus decisions, featuring opt-in background history retention/pruning.
5. **Light Client & Decentralized Comms:**
   - Light-client verification (`kovanica-light`, `kovanica-lightnode`) following committed leader headers and committee seals without full DAG execution. Light nodes earn a 20% block reward share across 32 witness slots.
   - UniFFI mobile bindings (`kovanica-light-ffi`) powering native Android and iOS light wallet clients.
   - Cryptographic communications suite (`kovanica-comms-core`, `kovanica-comms-crypto`, `kovanica-comms-relay`) providing E2E sealed messaging (X25519 + XChaCha20-Poly1305) and canonical comms identity.

---

## 2. Tokenomics (Frozen & Normative)

Canonical parameters implemented in `crates/kovanica-staking/src/lib.rs` and documented in [`docs/TOKENOMICS.md`](docs/TOKENOMICS.md):

| Parameter | Value | Description |
|-----------|-------|-------------|
| **Total Supply** | **90,200,000 KVNC** | Hard maximum supply ceiling (`90_200_000 * 10^9` atoms) |
| **Decimals** | **9** | Smallest unit: 1 atom = $10^{-9}$ KVNC |
| **Founder Premine** | **200,000 KVNC** | Allocated at genesis to the founder address |
| **Genesis Validator Allocation** | **0 KVNC** | Retired with the PoA/hybrid decision: there is no stake in the consensus path, and the former 1,000,000 KVNC is folded into the mining budget |
| **Treasury Allocation** | **8,000,000 KVNC** | Linear vesting over 8 years (1,000,000 KVNC/year) for development and grants |
| **Mining Subsidy Budget** | **82,000,000 KVNC** | Derived subsidy pool: $90.2\text{M} - 0.2\text{M} - 8\text{M} = 82\text{M}$ KVNC (`NoStake82M`) |
| **Initial Block Reward** | **2.5 KVNC** | Minted on committed blocks to the block author ($5 \times 10^9 / 2$ atoms) |
| **Subsidy Era Length** | **8,200,000 blocks** | Rewarded blocks per era (`SUBSIDY_ERA_BLOCKS_NO_STAKE_82M`) |
| **Reward Decay Rate** | **$\times 3/4$** | Emission multiplies by $3/4$ (25% decay) at each era boundary |
| **Fee Split** | **3/4 burn, 1/4 miner** | On kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) (`NoStake82M`); 100% burned on kovanica-devnet (chain ID 3, including local single-node testing) |
| **DAA Targets** | **Chain-specific** | kovanica-mainnet (chain ID 1) easiest `0x1f00_ffff`; kovanica-testnet (chain ID 2) and kovanica-devnet (chain ID 3) easiest `0x1f7f_ffff`, hardest `0x1e00_ffff` |
| **Minimum Validator Stake** | **50,000 KVNC** | `MIN_VALIDATOR_STAKE`; legacy / non-consensus — kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) have no validator committee |
| **Minimum Delegation** | **50,000 KVNC** | `MIN_DELEGATION`; legacy / non-consensus |
| **Active Validator Set** | **None on hybrid** | Legacy field: uncapped stake set; hybrid networks (kovanica-mainnet and kovanica-testnet) operate without validators |
| **Unbonding Period** | **100,000 blocks** | Legacy / non-consensus: committed leader blocks ($\approx 13.9$ days at 12 s/leader) |
| **Jail Duration** | **7,200 blocks** | Committed leader heights (`JAIL_ROUNDS`, $\approx 1$ day = 3 epochs; legacy) |
| **Epoch Duration** | **8 hours** | 7,200 DAG rounds = 2,400 committed leader heights (independent of era; legacy) |
| **Slashing Penalty** | **500 bps (5%)** | Legacy / non-consensus: active from genesis (`SLASHING_ACTIVE_FROM_ROUND = 0`, P4-6), but hybrid networks have no staking validator to slash |
| **Light-Node Reward Share** | **20% (2,000 bps)** | Escrowed for light-node witnesses across 32 winning slots per epoch |
| **Target Block Duration** | **4,000 ms (4 s)** | Target block interval (`TARGET_BLOCK_MS = 4000`), GHOSTDAG parameter $K=5$ |

---

## 3. Repository Layout

The monorepo is organized into 47 workspace crates (41 active, 6 stubs), 4 TypeScript packages, operational deployment scripts, and specifications (client apps were extracted to `BetterCallDzuks/kovanica-apps`, web frontend to `BetterCallDzuks/kovanica-web`):

```text
├── crates/                    # 47 workspace Rust crates (41 active, 6 stubs)
│   ├── kovanica-bench         # Benchmark suite
│   ├── kovanica-cli           # CLI client (kovanica), key generators, wallet, TUI
│   ├── kovanica-codec         # [STUB] Minimal versioned blob serialization wrapper
│   ├── kovanica-common        # Shared contract types, Host trait, and WASM bindings
│   ├── kovanica-comms-core    # Canonical comms identity derivation
│   ├── kovanica-comms-crypto  # 1:1 E2E message encryption (X25519 + XChaCha20-Poly1305)
│   ├── kovanica-comms-relay   # Store-and-forward relay server for opaque comms envelopes
│   ├── kovanica-consensus     # GHOSTDAG ordering & committer (legacy Mysticeti wave/leader code retained)
│   ├── kovanica-consensus-sim # [STUB] Consensus simulation scenario harness placeholder
│   ├── kovanica-contract-sdk  # WASM smart contract SDK and storage helpers
│   ├── kovanica-crypto        # Ed25519, BLAKE3, and Ristretto255 ECVRF cryptographic primitives
│   ├── kovanica-dag           # Causal history DAG, block manager, and mergesets
│   ├── kovanica-devnet        # Multi-node devnet configuration generator
│   ├── kovanica-escrow        # Lightnode reward escrow
│   ├── kovanica-execution     # State transitions, GHOSTDAG execution ordering, rewards, fee split
│   ├── kovanica-faucet        # Rate-limited testnet faucet daemon
│   ├── kovanica-fee           # Fee schedule, gas calculation, and metering
│   ├── kovanica-governance    # [STUB] In-memory proposal and voting placeholder
│   ├── kovanica-htlc          # Hash Time-Locked Contract (atomic swaps)
│   ├── kovanica-hw-signer     # [STUB] Hardware/external signer interface demo
│   ├── kovanica-indexer       # Block scanner and indexing service
│   ├── kovanica-keystore      # Encrypted keystore v2 (Argon2id + XChaCha20-Poly1305)
│   ├── kovanica-light         # Light-client verification engine (headers, seals, proofs)
│   ├── kovanica-light-ffi     # UniFFI language bindings for mobile integration
│   ├── kovanica-light-proofs  # Blake3 Merkle inclusion proofs
│   ├── kovanica-lightnode     # Light node daemon binary (kovanica-lightnode)
│   ├── kovanica-mempool       # Nonce-tracking fee-priority transaction pool
│   ├── kovanica-migrate       # State migration framework and registry
│   ├── kovanica-multisig      # M-of-N threshold multisig contract
│   ├── kovanica-name-registry # On-chain comms name registry smart contract (RFC-008)
│   ├── kovanica-network       # libp2p swarm (TCP, Noise, Yamux, Gossipsub, peer scoring, block sync)
│   ├── kovanica-nft           # Standardized non-fungible token contract
│   ├── kovanica-node          # Full-node daemon binary (kovanica-node), miner, and genesis tooling
│   ├── kovanica-oracle        # [STUB] In-memory price feed oracle placeholder
│   ├── kovanica-p2p-identity  # P2P peer identity and key derivation
│   ├── kovanica-params        # Canonical protocol parameters, tokenomics constants, DAA targets
│   ├── kovanica-rpc           # JSON-RPC 2.0 & WebSocket server, metrics, OpenAPI generator
│   ├── kovanica-runtime       # Wasmi WebAssembly engine and gas metering
│   ├── kovanica-sdk           # Client SDK and contract interfaces
│   ├── kovanica-snapshot      # State snapshot export/verify/import CLI tool
│   ├── kovanica-staking       # Emission curves (live) + legacy staking/validator/slashing state
│   ├── kovanica-storage       # redb embedded storage engines, state trees, and block store
│   ├── kovanica-sync          # [STUB] Block/snapshot sync trait definitions
│   ├── kovanica-token         # Standardized fungible token contract and AMM pool
│   ├── kovanica-types         # Core primitives (Block, Transaction, Address, PoW header)
│   ├── kovanica-vault         # Time-lock and linear vesting vault contracts
│   └── kovanica-wallet-core   # Wallet account management and key derivation
├── packages/                  # TypeScript packages (web frontend & client tools)
│   ├── api-client             # Minimal typed fetch client for JSON-RPC
│   ├── console                # React 18 + Vite web console for node management
│   ├── signer                 # Browser transaction signer (v1 signature format)
│   └── web                    # React 18 + Vite block explorer application
├── apps/                      # Pointer to BetterCallDzuks/kovanica-apps (client apps extracted)
│   └── README.md              # Links to Android, iOS, and Tauri desktop applications repo
├── docs/                      # Technical specifications, RFCs, ADRs, and guides
│   ├── adr/                   # Architecture Decision Records (0001 Weighted Consensus [superseded], 0002 Keystore, 0003 Hybrid PoW + GHOSTDAG)
│   ├── design/                # In-depth designs (epoch rotation, multi-proposer DAG)
│   ├── rfcs/                  # Wire protocol RFCs (RFC-009 Vote Sync, RFC-010 Slashing [legacy/gated], RFC-011 Skips)
│   └── archive/               # Historical plans, runbooks, and superseded drafts (README indexed)
├── ops/                       # Docker compose, genesis ceremony, benchmark, and monitoring configs
└── scripts/                   # Validation, hook installation, and build helper scripts
```

---

## 4. Quick Start Guide

### Prerequisites
- **Rust Toolchain:** Stable Rust (MSRV 1.90+).
- **C Compiler & CMake:** Required for building cryptographic and storage C dependencies.
- **Node.js (Optional):** Version 18+ for building packages in `packages/` and desktop webviews.

### 4.1 Building and Testing the Workspace

Clone the repository and compile all workspace crates:

```bash
git clone https://github.com/BetterCallDzuks/kovanica-l1.git
cd kovanica-l1

# Build the complete Rust workspace
cargo build --workspace

# Run the test suite (excluding the tests that spawn real nodes; libtest
# matches test-function names, so those five are named explicitly)
cargo test --workspace -- --skip live_transaction_commit --skip live_two_node_vote_commit_execute --skip three_validators_rotate_leaders_and_sustain_commits --skip four_validators_sustain_commits_past_pruning_boundary --skip isolated_hybrid_acceptance_execution_and_recovery

# ...and those four on their own, one test at a time (each starts a 2-4 node
# cluster on localhost and expects to reach a committed height in time):
bash scripts/ci-local.sh cluster

# Local quality gate — the same subcommands CI runs (scripts/ci-local.sh)
bash scripts/ci-local.sh all

# ...or one at a time:
bash scripts/ci-local.sh fmt      # cargo fmt --all -- --check
bash scripts/ci-local.sh clippy   # cargo clippy --workspace --all-targets --locked -- -D warnings
bash scripts/ci-local.sh test     # cargo test --workspace --locked (minus the cluster tests)
bash scripts/ci-local.sh cluster  # the cluster tests on their own, one at a time
bash scripts/ci-local.sh secrets  # gitleaks over the whole git history
bash scripts/ci-local.sh audit    # cargo audit (nightly in CI; needs cargo-audit)

# MSRV spot check (not in CI: rust-toolchain.toml pins 1.91)
cargo +1.90 build --workspace --all-targets
```

On Windows, run the gate from Git Bash: the WSL `bash` cannot see the Windows Rust
toolchain.

---

### 4.2 Running a Local Read-Only / RPC Node

The fastest way to run a local node for development and JSON-RPC access without generating validator signing keys:

```bash
# Copy example configuration
cp config.example.toml config.toml

# Start the node as a non-validating read-only RPC node:
KOVANICA_RUN_VALIDATOR=false cargo run -p kovanica-node -- --config config.toml
```

*(Alternatively, set `run_validator = false` inside `config.toml` and launch `cargo run -p kovanica-node -- --config config.toml`).*

**Verify node health:**
```bash
curl -fsS http://127.0.0.1:8545/health
# Returns: {"status":"ok","peer_count":0,"is_healthy":true,...} (HTTP 200)
```

---

### 4.3 Running a Local Block-Authoring (Mining) Node

On kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) blocks come from Hybrid PoW + GHOSTDAG mining, not from a validator committee. `run_validator` and `validator_key` below only gate the legacy Mysticeti signing path; mining is configured in the `[mining]` section (see [`docs/MINING.md`](docs/MINING.md)).

1. **Generate a signing key:**
   ```bash
   # Generate a 32-byte hex seed (mode 0600)
   python -c "import secrets; print(secrets.token_hex(32))" > validator.key
   chmod 600 validator.key
   ```
2. **Configure `config.toml`:**
   ```toml
   run_validator = true
   validator_key = "validator.key"
   data_dir = "./data"
   listen_addr = "0.0.0.0:8000"
   rpc_addr = "127.0.0.1"
   rpc_port = 8545
   ```
3. **Verify configuration without booting:**
   ```bash
   cargo run -p kovanica-node -- --config config.toml --check-config
   ```
4. **Boot the node:**
   ```bash
   cargo run -p kovanica-node -- --config config.toml
   ```

---

### 4.4 Interacting via JSON-RPC 2.0

The node exposes HTTP JSON-RPC 2.0 on `POST /rpc`, WebSocket push events on `GET /ws`, health checks on `GET /health`, and Prometheus metrics on `GET /metrics`.

**Query current block height:**
```bash
curl -s -X POST http://127.0.0.1:8545/rpc \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"kovanica_blockNumber","params":[]}'
```
Response:
```json
{"jsonrpc":"2.0","id":1,"result":"0x0"}
```

**Query node sync status:**
```bash
curl -s -X POST http://127.0.0.1:8545/rpc \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"kovanica_syncStatus","params":[]}'
```

**Supported JSON-RPC Methods (37 Core Methods):**
- **Chain & Block:** `kovanica_blockNumber`, `kovanica_getBlockByHash`, `kovanica_getBlockByNumber`, `kovanica_getBlockHeaderByNumber`, `kovanica_syncStatus`
- **Transactions, Accounts & Execution:** `kovanica_sendRawTransaction`, `kovanica_getTransactionReceipt`, `kovanica_getTransactionByHash`, `kovanica_getTransactionHistory`, `kovanica_getPendingTransactions`, `kovanica_requestAirdrop`, `kovanica_estimateFee`, `kovanica_estimateGas`, `eth_estimateGas`, `kovanica_call`, `eth_call`, `kovanica_getBalance`, `kovanica_getNonce`, `kovanica_getCode`, `kovanica_getStorageAt`, `kovanica_getLogs`
- **Mining & GHOSTDAG:** `kovanica_getWork`, `kovanica_submitWork`, `kovanica_getMiningInfo`, `kovanica_getDagTips`
- **Consensus & Staking (legacy):** `kovanica_getValidators`, `kovanica_getStake`, `kovanica_getRewards`, `kovanica_getLeaderSchedule`, `kovanica_getCommittee`, `kovanica_getCommitteeInfo`
- **Light Client & Verification:** `kovanica_getLeaderHeader`, `kovanica_getCommitSeals`, `kovanica_getTxProof`, `kovanica_getAccountProof`, `kovanica_getLightSet`, `kovanica_lightClientCheckpoint`

**WebSocket Subscription Topics (`GET /ws`):**
- `newHeads`: Emitted when a new block is accepted into the DAG.
- `newCommittedLeader`: Emitted when consensus commits a leader sub-DAG.
- `pendingTransactions`: Emitted when a validated transaction enters the mempool.
- `logs`: Emitted for execution receipts of committed sub-DAG transactions.
- `newSealedHeader`: Emitted when an executed leader header is sealed.

---

### 4.5 CLI Client Usage (`kovanica`)

The `kovanica-cli` crate provides the primary command-line wallet and management tool:

```bash
# Key management (creates encrypted keystore.json using Argon2id + XChaCha20-Poly1305)
cargo run -p kovanica-cli --bin kovanica -- keygen --out keystore.json

# Derive canonical PRO-21 address from keystore
cargo run -p kovanica-cli --bin kovanica -- address --key-file keystore.json

# Launch interactive Terminal User Interface (TUI) wallet
cargo run -p kovanica-cli --bin kovanica -- tui --keystore keystore.json

# Query account balance
cargo run -p kovanica-cli --bin kovanica -- balance <address>

# Transfer KVNC (atoms: 1 KVNC = 1_000_000_000 atoms)
cargo run -p kovanica-cli --bin kovanica -- transfer \
  --to <recipient-address> \
  --amount 1000000000 \
  --keystore keystore.json

# Mining block authoring (Hybrid PoW + GHOSTDAG)
cargo run -p kovanica-cli --bin kovanica -- miner run \
  --address <miner-payout-address> \
  --threads 4

# Stake as a validator (legacy / non-consensus; refused fail-closed on hybrid networks per #233)
cargo run -p kovanica-cli --bin kovanica -- stake \
  --amount 50000000000000 \
  --keystore keystore.json

# Delegate to a validator (legacy / non-consensus; refused fail-closed on hybrid networks per #233)
cargo run -p kovanica-cli --bin kovanica -- delegate \
  --validator <validator-address> \
  --amount 10000000000 \
  --keystore keystore.json
```

---

### 4.6 Multi-Node Devnet via Docker Compose

To run a complete 4-node local cluster (1 seed node + 3 block-authoring nodes):

```bash
# 1. Build CLI binary for devnet key generation
cargo build --release -p kovanica-cli

# 2. Generate local devnet keys and genesis
./ops/docker/validators/generate.sh

# 3. Build Docker container image
docker build -t kovanica-node:local .

# 4. Launch the compose cluster
docker compose up -d

# 5. Check cluster health and logs
docker compose ps
curl -fsS http://127.0.0.1:8545/health
curl -fsS http://127.0.0.1:8546/health
```

---

## 5. Network Configuration & Registry

Default network configuration parameters (`crates/kovanica-node/src/config.rs`):

| Parameter | Environment Variable | Default Value | Description |
|-----------|----------------------|---------------|-------------|
| `data_dir` | `KOVANICA_DATA_DIR` | `./data` | Database storage directory |
| `listen_addr` | `KOVANICA_LISTEN_ADDR` | `0.0.0.0:8000` | P2P listen address (TCP) |
| `rpc_addr` | `KOVANICA_RPC_ADDR` | `127.0.0.1` | JSON-RPC bind host |
| `rpc_port` | `KOVANICA_RPC_PORT` | `8545` | JSON-RPC HTTP/WS port |
| `bootnodes` | `KOVANICA_BOOTNODES` | `[]` (empty) | Comma-separated bootstrap peer multiaddrs |
| `max_peers` | `KOVANICA_MAX_PEERS` | `50` | Maximum active P2P peers |
| `round_duration_ms` | `KOVANICA_ROUND_DURATION_MS` | `4000` | Consensus round target duration in ms |
| `run_validator` | `KOVANICA_RUN_VALIDATOR` | `true` | Legacy Mysticeti signing path; on kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2) mining is driven by `[mining]` |
| `rpc_rate_limit_per_min` | `KOVANICA_RPC_RATE_LIMIT_PER_MIN` | `60` | Token-bucket rate limit per client IP |
| `idle_shutdown_secs` | `KOVANICA_IDLE_SHUTDOWN_SECS` | `0` | Opt-in clean shutdown after N seconds of no RPC/WS/mempool activity (`0` disables; pairs with `systemd` `LISTEN_FDS` socket activation via [`ops/systemd/kovanica-node-ondemand.socket`](ops/systemd/kovanica-node-ondemand.socket)) |
| `mining.on_demand` | `KOVANICA_MINING_ON_DEMAND` | `false` | Opt-in on-demand mining: pauses at ~0% CPU when mempool is empty and wakes on tx arrival (local/dev/private chains) |
| `mining.on_demand_trailing_blocks` | `KOVANICA_MINING_ON_DEMAND_TRAILING_BLOCKS` | `0` | Optional trailing empty blocks to mine after a non-empty block when `mining.on_demand = true` |

*RPC writes require bearer authentication (#234); `KOVANICA_RPC_AUTH` must never be disabled.*

### Chain ID Registry
- **`1`**: **kovanica-mainnet** (chain ID 1) (`MAINNET`) — strictly enforces PRO-21 canonical base32 addresses; consensus parameters frozen. Official network tag: `1-f35df34c92001436`. `funded_accounts.toml` strictly forbidden. Release tag `v1.0.0-mainnet`.
- **`2`**: **kovanica-testnet** (chain ID 2) (`TESTNET` / `HYBRID_TESTNET`) — canonical Hybrid PoW + GHOSTDAG public testnet; enforces PRO-21 base32 addresses (legacy hex rejected). Official network tag: `2-24cdb5fadd98b207`. Node release: `v0.3.0-node`. External peers bootstrap at `testnet.kovanica.online:8000` (DNS name only; the name resolves to every seed). **As of 2026-11-30 the testnet is down: the old `seed1` host was lost and no replacement is ordered (see `docs/LAUNCH-READINESS-5D.md`).**
- **`3`**: **kovanica-devnet** (chain ID 3, also used for local single-node testing) (`DEVNET`) — devnet; lenient address parsing; allows parameter overrides.

### Operator CLI & Observability Surfaces
- **CLI Diagnostics & Offline Inspectors (`kovanica-cli`)**:
  - `kovanica node doctor`: Pre-flight RPC latency, chain ID, frozen canonical network tag, JSON-RPC 2.0 batch, peer/sync, and optional Stratum `/health` + `/workers` diagnostics.
  - `kovanica rpc probe <url> [--expected-chain-id <id>] [--json]`: Single-POST JSON-RPC 2.0 batch probe with `X-Kovanica-Network-Tag`, `X-Kovanica-Rpc-Version`, and `X-Kovanica-Chain-Id` header verification.
  - `kovanica snapshot verify <path> [--expected-chain-id <id>] [--json]`: Pre-restore manifest schema, path-safety, BLAKE3 checksum, and canonical network tag verification.
  - `kovanica address inspect <addr> [--expected-chain-id <id>] [--json]`: Offline PRO-21 (`kvnc…dag` / `tknc…dag`) checksum and chain-policy inspector.
  - `kovanica tx decode <hex> [--chain-id <id>] [--json]`: Offline Bincode wire transaction decoder & Ed25519 signature verifier.
  - `kovanica tx envelope encode|decode`: Offline air-gapped `kvnc-tx:v1:<base64url>` BLAKE3-checksummed envelope codec (byte-compatible with `kovanica-sdk`).
- **Service Telemetry & Monitoring (`ops/monitoring/`)**:
  - **RPC (`kovanica-rpc`)**: `kovanica_mempoolStats`, identity headers (`X-Kovanica-Chain-Id`, `X-Kovanica-Network-Tag`, `X-Kovanica-Rpc-Version`), OpenMetrics `/metrics`, `kovanica-rpc-dashboard.json`, `kovanica-rpc-alerts.yml`.
  - **Stratum (`kovanica-stratum`)**: Graceful drain (`client.reconnect`, `/health` `"draining"`, `--drain-timeout-secs`), OpenMetrics (`stratum_active_workers`, `stratum_vardiff_adjustments_total`, `stratum_graceful_drain_active`), `kovanica-stratum-alerts.yml`.
  - **Faucet & Indexer (`kovanica-faucet`, `kovanica-indexer`)**: OpenMetrics `/metrics` (`faucet_*`, `indexer_*`), structured indexer `/health` (`sync_state`, `lag_blocks`), faucet identity headers, `kovanica-faucet-indexer-alerts.yml`, and `ops/monitoring/check-cluster.py` (with `test_check_cluster.py`).
  - **Lightnode (`kovanica-lightnode`)**: `verify_canonical_network_tag` and `LightnodeSyncSummary` (`Synced` / `CatchingUp` / `Stalled`).

---

## 6. Key Documentation Links

Detailed architectural specifications and operational runbooks:

- **System Architecture:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Tokenomics Specification:** [`docs/TOKENOMICS.md`](docs/TOKENOMICS.md)
- **PoW Mining Guide:** [`docs/MINING.md`](docs/MINING.md)
- **Contract Execution & ABI:** [`docs/CONTRACTS.md`](docs/CONTRACTS.md) and [`docs/EXAMPLES.md`](docs/EXAMPLES.md)
- **Gas & Metering Schedule:** [`docs/GAS_SCHEDULE.md`](docs/GAS_SCHEDULE.md)
- **Signature & Domain Format:** [`docs/SIGNATURE_FORMAT.md`](docs/SIGNATURE_FORMAT.md)
- **Governance Specification (historical/superseded under no-stake Hybrid PoW + GHOSTDAG):** [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md)
- **Audit Scope & Threat Model:** [`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md)
- **Documentation Archive Index:** [`docs/archive/README.md`](docs/archive/README.md)
- **JSON-RPC Reference:** [`docs/RPC.md`](docs/RPC.md)
- **Comprehensive 2026 Audit Report (point-in-time):** [`docs/AUDIT_REPORT_2026.md`](docs/AUDIT_REPORT_2026.md)
- **Mainnet Launch & Monitoring Runbook (operational runbook for Hybrid PoW + GHOSTDAG):** [`docs/MAINNET-RUNBOOK.md`](docs/MAINNET-RUNBOOK.md)
- **Genesis Key Ceremony Protocol (normative procedure; mainnet ceremony executed in #290, tag `1-f35df34c92001436`):** [`docs/KEY-CEREMONY.md`](docs/KEY-CEREMONY.md)
- **Mainnet Launch Freeze Checklist:** [`docs/MAINNET-FREEZE-CHECKLIST.md`](docs/MAINNET-FREEZE-CHECKLIST.md)
- **Explorer & Console Deployment Guide:** [`docs/EXPLORER.md`](docs/EXPLORER.md)

---

## 6.5 Versioning

The Kovanica project uses four versioning schemes:

| Scheme | What it versions | Example | Source of truth |
|--------|-----------------|---------|-----------------|
| **Rust workspace** | All `kovanica-*` crates in `kovanica-l1` | `1.0.0` | `kovanica-l1/Cargo.toml` (`version.workspace`) |
| **Node release** | `kovanica-node` binary releases (per network tag) | `v1.0.0-node` | Git tag `vX.Y.Z-node` on `kovanica-l1`; `X.Y.Z` must match the workspace version |
| **Mainnet RC** | Mainnet release candidate | `v1.0.0-mainnet` | Planned Git tag on `kovanica-l1` |
| **TS SDK** | `kovanica-sdk` TypeScript package | `v1.0.0` | `kovanica-sdk/package.json` |

The Rust workspace version (`1.0.0`) applies to all crates in `kovanica-l1` and is bumped together. The node release tag (`vX.Y.Z-node`) is a prebuilt binary artifact for a specific network tag (e.g. chain 2 testnet `2-24cdb5fadd98b207`); `release-node.yml` requires `X.Y.Z` to equal the `kovanica-node` crate version, which inherits `[workspace.package] version`, so the next node release must be tagged `v1.0.0-node` (the existing `v0.3.0-node` release remains valid and installable). The mainnet RC tag (`v1.0.0-mainnet`) will be created at mainnet launch (`1.1.2027`).

In `STATE.md`, the reference to `kovanica-sdk ... (v0.3.0)` refers to the **TypeScript SDK package** (`kovanica-sdk/package.json`), not the Rust workspace crate.

---

## 7. Status, Security & License

- **Project Status:** Mainnet Release Candidate / Freeze (`v1.0.0-mainnet`). Consensus parameters frozen; external security audit scoped for KovanicaHash and Wasmi.
- **Quality Gates & CI:** Automated gate in `.github/workflows/ci.yml` enforces `cargo fmt`, `cargo clippy -- -D warnings`, doc linting (`scripts/lint_docs.py`), `cargo deny` (licenses, advisories, bans, and sources), full-history `gitleaks 8.24.3`, and the complete workspace test suite. Local gate reproducibility is supported via `bash scripts/ci-local.sh all` and automated cluster soak testing via `ops/soak/run-soak.sh`.
- **Security Audit:** External audit scoping and templates are maintained in [`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md) and [`docs/AUDITOR-INVITATION.md`](docs/AUDITOR-INVITATION.md). Formal independent audits are scheduled prior to mainnet launch.
- **License:** The Kovanica codebase is distributed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**.


## Ecosystem Repositories

| Repository | Role |
| :--- | :--- |
| **[BetterCallDzuks/kovanica-l1](https://github.com/BetterCallDzuks/kovanica-l1)** | Rust Layer-1 node, Hybrid PoW + GHOSTDAG consensus, Wasmi runtime, RPC, Stratum, Faucet, Indexer, Lightnode, `kovanica-light-ffi` & CLI |
| **[BetterCallDzuks/kovanica-sdk](https://github.com/BetterCallDzuks/kovanica-sdk)** | Official TypeScript SDK (`v0.5.0`) — browser & Node.js client, failover transport, facades, offline codecs & air-gap envelopes |
| **[BetterCallDzuks/kovanica-web](https://github.com/BetterCallDzuks/kovanica-web)** | Public site, BlockDAG Explorer, Faucet, Pool portal & API Reference (`kovanica.online`) |
| **[BetterCallDzuks/kovanica-apps](https://github.com/BetterCallDzuks/kovanica-apps)** | Client apps — `wallet-web`, `console-desktop`, `node-desktop`, `desktop`, Android & iOS (see [`apps/README.md`](apps/README.md)) |
| **[BetterCallDzuks/kovanica-playground](https://github.com/BetterCallDzuks/kovanica-playground)** | Interactive developer RPC console & 7 `kovanica-sdk v0.5.0` studios |

