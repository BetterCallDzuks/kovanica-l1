# KVNC Tokenomics Specification

Canonical constants: `crates/kovanica-params`.

**Version:** 0.3.0  
**Status:** Approved by Toni (2026-11-06)

---

## 1. Supply Overview

Kovanica runs pure **Hybrid PoW + GHOSTDAG** (`NoStake82M`) with **no stake in consensus** and **no validator committee**. All 82,000,000 KVNC of mining subsidy are emitted solely through Proof-of-Work block rewards.

| Allocation | Amount (`NoStake82M`) | % of Total | Notes |
|------------|-----------------------|------------|-------|
| Mining subsidy | **82 000 000 KVNC** | 90.91 % | Emitted via PoW block rewards |
| Treasury | **8 000 000 KVNC** | 8.87 % | 1 M / year × 8 years, linear vesting |
| Founder premine | **200 000 KVNC** | 0.22 % | Unlocked at genesis |
| **Total supply** | **90 200 000 KVNC** | **100 %** | **Hard cap** |

Decimals: **9** (1 KVNC = 1 000 000 000 base units / atoms).

---

## 2. Block Reward Schedule (`NoStake82M`)

- **Scope & Gating:** Required on both kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2). The node refuses to start a hybrid chain with any other emission policy (fail closed).
- **Initial reward:** 2.5 KVNC (`2_500_000_000` base units).
- **Era length:** **8 200 000** rewarded blocks (`SUBSIDY_ERA_BLOCKS_NO_STAKE_82M`).
  The first rewarded block is defined as index 0: indices `0..8_199_999` use the initial reward, index `8_200_000` starts era 1.
- **Decay:** × ¾ every 8,200,000 rewarded blocks, evaluated using exact integer arithmetic:
  `reward = reward * 3 / 4` (no floating point).
- **Terminal Remainder Payout:**
  Integer division rounding causes scheduled block rewards to reach zero at era 73 (rewarded block index 598,600,000).
  At that exact block, total scheduled issuance across eras 0..72 equals `81_999_999_147_200_000` base units.
  The exact remaining mining budget of **852 800 000 base units** (0.8528 KVNC) is paid out ONCE to the next eligible rewarded block.
  Thereafter, block rewards mint exactly zero.
  - Scheduled issuance (eras 0..72): `81_999_999_147_200_000` base units
  - Terminal remainder (era 73, once): `852_800_000` base units
  - Hard mining cap: `82_000_000_000_000_000` base units = **82 000 000 KVNC** exactly.
- **Sub-DAG Multi-Block Counting:**
  In GHOSTDAG hybrid PoW, each committed sub-DAG can contain multiple blocks. Every blue block in a committed sub-DAG is rewarded in canonical consensus topological order. The persistent rewarded block counter (`rewarded_block_count`) increments per block.
- **Activation & Persistence:**
  - Persisted in storage tables `EMISSION_POLICY` and `MINING_REWARD_STATE`.
  - Configured via `emission_policy = "no-stake-82m"` in the genesis config, CLI (`--emission-policy no-stake-82m`), or environment variable (`KOVANICA_EMISSION_POLICY=no-stake-82m`).

---

## 3. Reward Distribution & Light-Node Share

1. GHOSTDAG (`K = 5`, `4000 ms` target block) orders blue PoW blocks into a `CommittedSubDag`.
2. The execution layer credits the block subsidy directly to each block's declared PRO-21 miner payout address (`BlockHeader.payout`).
3. Treasury vesting advances deterministically at the 4 s hybrid cadence (`HYBRID_BLOCKS_PER_YEAR = 7_884_000`).
4. **Light-node share (`LIGHT_REWARD_BPS = 2 000`, 20 %):** escrowed across 32 winning light-node witness slots.

---

## 4. Treasury Vesting

- Total: **8 000 000 KVNC**
- Schedule: **1 000 000 KVNC per year** for 8 years
- Cadence: `HYBRID_BLOCKS_PER_YEAR = 7 884 000` (at 4 s target block interval)
- Vesting is advanced automatically as blocks commit.
- The treasury address can `claim()` only the already-vested portion.

```text
year 0          year 1          year 2          …          year 8
|---------------|---------------|---------------|-----------|
0 KVNC          1 M             2 M             …          8 M (capped)
```

---

## 5. Circulating Supply Formula

```
circulating ≈ FOUNDER_PREMINE
            + total_mining_issued
            + treasury.vested
```

Capped at `TOTAL_SUPPLY` (90 200 000 KVNC). Genesis circulating supply is **200 000 KVNC** (founder premine only); treasury vests linearly over 8 years.

Note that burned transaction fees permanently reduce the total tokens held in user and miner accounts (`sum_of_balances = initial_balances + mining_subsidy − cumulative_fees_burned`). The formal circulating supply tracking formula in `circulating_supply_with_policy` accounts for total issued and vested tokens, while burned fees reduce held circulating supply in the ledger.

### 5.1 Fees (PRO-53 Fee Split and Burn)

Under PRO-53, transaction fees on hybrid networks (kovanica-mainnet chain ID 1 and kovanica-testnet chain ID 2 under `NoStake82M`) are split between network deflation and block miners:
- For each confirmed blue block, the total debited transaction fees `F` are calculated (including failed-body transactions where fee and nonce were debited; refused transactions count 0).
- **Miner share:** If the block commits a valid miner payout address (`BlockHeader.payout`), the miner is credited `miner_fee = floor(F / 4)` in the execution write transaction.
- **Burn share:** The remainder `burn_fee = F - miner_fee` is permanently burned (at least 3/4 of all debited fees, plus any integer division rounding remainder, ensuring at most 3 atoms extra burned).
- **No payout address:** If an executed block has no payout address, 100% of its fees are burned (`burn_fee = F`).
- **Red blocks:** Red (`non_blue`) blocks are not executed in that round; they pay and burn 0.
- **Accounting:** Persistent counters `cumulative_fees_burned` and `cumulative_fees_to_miners` track lifetime fees in dedicated state storage and are exposed via `kovanica_getMiningInfo`. Miner fee shares are fee redistributions, not new issuance, and do not increment `cumulative_mining_issued` or count toward the 82M subsidy cap.
- **Devnet:** On kovanica-devnet (chain ID 3), transaction fees are 100% burned.

---

## 6. Implementation Locations

| Component                    | Crate / Module                          |
|-----------------------------|-----------------------------------------|
| Constants & emission math   | `kovanica-params`, `kovanica-staking`   |
| Types & Policy Definitions  | `kovanica-types::emission`              |
| Storage & Persistence       | `kovanica-storage::StateStore`          |
| Execution & Sub-DAG Rewards | `kovanica-execution::ExecutionContext`  |
| Node Config & Genesis Init  | `kovanica-node`                         |
| Consensus & CommittedSubDag | `kovanica-consensus`                    |

### 6.1 Canonical constants (`crates/kovanica-params/src/lib.rs`)

| Constant | Canonical value |
|----------|-----------------|
| `DECIMALS` / `ONE_KVNC` | 9 decimals, 1 KVNC = 1 000 000 000 base units |
| `TOTAL_SUPPLY` | 90 200 000 KVNC (hard cap) |
| `FOUNDER_PREMINE` | 200 000 KVNC |
| `TREASURY_TOTAL` / `TREASURY_ANNUAL` / `TREASURY_YEARS` | 8 000 000 KVNC / 1 000 000 KVNC per year / 8 years (linear) |
| `MINING_SUBSIDY_BUDGET_NO_STAKE_82M` | 82 000 000 KVNC |
| `INITIAL_BLOCK_REWARD` (s₀) | 2.5 KVNC per block |
| `SUBSIDY_ERA_BLOCKS_NO_STAKE_82M` | 8 200 000 blocks per era |
| `DECAY_NUM` / `DECAY_DEN` | × ¾ per era |
| `HYBRID_BLOCKS_PER_YEAR` | 7 884 000 (4 s hybrid cadence; treasury vesting on Hybrid PoW + GHOSTDAG chains) |

---

## 7. Future Governance Notes

- Fee split: PRO-53 establishes a 3/4 burn, 1/4 miner fee split on kovanica-mainnet (chain ID 1) and kovanica-testnet (chain ID 2). Any future adjustment once mining subsidy is exhausted requires an explicit protocol activation plan.
