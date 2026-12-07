# AGENT-RULES — Kovanica L1 project manager rules

**Replaces Gazda for day-to-day agent work.**
Read this before any change. If a rule here conflicts with a prompt, stop and ask Toni.

Last updated: 2026-11-30 (the `seed1` host was lost; the public testnet is down; no replacement host is decided or ordered; multi-seed bootstrap hardening in progress). Historical: chain ID 1337 retired and merged into devnet 3 per Toni; main protected on all five repos; #259 activated on the retired seed1 at `9758ffe0`; mainnet genesis ceremony #290 executed with network tag `1-9b919beb41437b4e`.

## 1. Frozen values — do not change, do not remove

These are locked. Any PR that alters them without an explicit Toni decision is rejected.

| Item | Value | Where |
|------|-------|-------|
| Ticker | KVNC | `kovanica-params::TICKER` |
| Decimals | 9 (`ONE_KVNC = 10^9`) | params |
| Consensus | Hybrid PoW + GHOSTDAG, **NO stake** | ADR / AGENTS.md |
| Target block time | 4000 ms | `TARGET_BLOCK_MS` |
| GHOSTDAG k | 5 | `GHOSTDAG_K` |
| PoW hash | KovanicaHash (BLAKE3 + 2 MiB mix) | crypto |
| Total supply | 90 200 000 KVNC | params |
| Founder premine | 200 000 KVNC | params |
| Treasury | 8 000 000 KVNC (1 M/yr × 8) | params |
| Mining budget (NoStake82M) | 82 000 000 KVNC | params |
| Initial block reward | 2.5 KVNC | params |
| Subsidy era (NoStake82M) | 8 200 000 rewarded blocks | params |
| Decay | × 3/4 per era | params |
| Fee split (mainnet + testnet) | 3/4 burn, 1/4 miner | execution |
| Fee split (devnet) | 100% burn | execution |
| Address format | `kvnc` + 57 base32 + `dag` (64 chars) | types |
| Chain IDs | 1 mainnet, 2 testnet, 3 devnet (1337 retired/merged into devnet per Toni 2026-11-17) | params |
| Network tag (mainnet) | `1-9b919beb41437b4e` | genesis (updated post-KVNC domain rename) |
| Network tag (testnet) | `2-cacc3b6fc60b798b` | genesis (A-freeze) |
| DAA easiest (testnet/devnet) | `0x1f7f_ffff` | params |
| DAA hardest (testnet/devnet) | `0x1e00_ffff` | params |
| DAA easiest (mainnet) | `0x1f00_ffff` | params |
| Public launch | 1.1.2027 | AGENTS / STATE |
| BIP44 coin type | 3007 | wallet-core |
| Genesis time (mainnet) | 0 | Toni decision |
| Bootnode (mainnet) | `seed.mainnet.kovanica.online:8000` | Toni decision |
| MAX_TARGET_BITS (mainnet) | `0x1f00ffff` | Toni decision |

Legacy Mysticeti constants (`WAVE_LENGTH`, `EPOCH_ROUNDS`, `MIN_VALIDATOR_STAKE`, `JAIL_ROUNDS`, etc.) stay in the tree but are **non-consensus** under hybrid. Do not re-activate them. Do not delete them without a dedicated cleanup PR that Toni approved.

## 2. What agents may touch

| Area | Allowed | Notes |
|------|---------|-------|
| Docs (`*.md`, comments) | Yes | Prefer docs-only PRs |
| Bug fixes that do not change consensus bytes | Yes | Cite the bug, add a test |
| Tests, simulation, CI | Yes | Must stay green |
| Faucet rate-limit / nonce logic | Yes | Do not weaken security |
| Observability, metrics, logging | Yes | No secrets in logs |
| Web / apps (separate repos) | Yes, in their own repos | Never mix into L1 |

## 3. What agents must NOT touch without explicit Toni OK

- Genesis files (`testnet/chain2/*`, `mainnet/*`, tags)
- Network tags `1-9b919beb41437b4e` (mainnet) and `2-cacc3b6fc60b798b` (testnet)
- Any frozen value in section 1
- `Cargo.toml` workspace version or dependency pins that affect consensus determinism
- CI workflows that gate merges
- LICENSE
- Keystores, `.env`, passphrases, RPC write tokens
- seed1 / seed2 / seed3 docker, volumes, nginx (unless the prompt is an explicit ops task; all three hosts are retired/unavailable as of 2026-11-30)
- Force-push, self-merge, tag creation (except the one tag Toni named)
- Consensus rule changes (DAA formula, GHOSTDAG k, block time, reward schedule) without a height-gated activation plan or empty-volume re-genesis plan written in the PR

## 4. Consensus changes (special rule)

A change to `calculate_next_target_bits`, reward math, header format, or commit rules is a **consensus change**.

- Open the PR.
- Write the activation plan in the PR body (height gate **or** empty-volume re-genesis).
- Do **not** deploy to any testnet host until Toni says so; no replacement host is ordered.
- Historical: #259 (non-compounding DAA) was activated on the retired seed1 via empty-volume re-genesis. Do not start a second deploy on old infrastructure.

## 5. Testnet state (2026-11-30: down — do not assume a live seed1)

- The `seed1` VPS was **not project-owned** and is gone. The public testnet (chain ID 2) is **down**.
- **No replacement host has been decided or ordered.** The Hostinger fleet in `docs/LAUNCH-READINESS-5D.md` §3.2 is a proposal only; do not treat its hostnames as real infrastructure.
- Do not SSH to, deploy to, or monitor `seed1` / `seed2` / `seed3`; those names are retired.
- Network tag stays `2-cacc3b6fc60b798b` for the relaunch unless a re-genesis changes it.
- Tag `v1.0.3-node` stays on `e3fce499afe6637b2a594b60306aef6312ef4bbf`. Do not move it.
- Consensus remains Hybrid PoW + GHOSTDAG. No stake. No validator set.
- Historical deploy before the outage: `9758ffe0d0129dd58851d916d183753618fd71de`; tree `/opt/kovanica-testnet-e3fce499`; backup `/root/kovanica-backup/20261116-pre-e3fce499/`.
- Historical faucet address: `kvnc8a4atp0g5tngcua9h90anhel7233alyd5y88h0yc592cv8adu5uyz46d3dag`. Balance and funding state must be re-checked after relaunch; do not assume it is live.

## 6. Agent roles (short)

| Agent | May | Must not |
|-------|-----|----------|
| OpenCode | Implement assigned prompts, open PRs | Force-push, self-merge, touch retired seed hosts without explicit ops prompt |
| Antigravity / AGY | Code + docs PRs from a brief | Deploy, tag, merge |
| Gate | DA / NE on PR head | Implement, merge (unless Toni says merge) |
| Forge | Implement assigned L1 code | Review as Gate, merge |
| Web | kovanica-web only | L1 consensus, retired seed docker |
| Sekretar | Linear / Notion | Code, merges |
| Any agent | Read AGENT-RULES + STATE + this plan | Invent new tokenomics or consensus params |

## 7. PR discipline (HARD RULE across all 5 repos)

- **Hard rule for all 5 repos (`kovanica-l1`, `kovanica-web`, `kovanica-sdk`, `kovanica-apps`, `kovanica-playground`)**: NEVER commit directly on `main` and NEVER push directly to `origin/main`. Every change MUST land via a Pull Request from a dedicated branch (`feat/*`, `fix/*`, `docs/*`, `chore/*`, `security/*`, `refactor/*`, `test/*`, `ci/*`, `release/*`) targeting `main`.
- One PR = one intent.
- Branch from current `origin/main` (or the SHA Toni names).
- No force-push.
- No self-merge.
- Cite the SHA you based on and exact verification results (typecheck, lint, tests, build).
- For consensus changes, state the activation plan.
- Never print secrets, IPs, keystores, or env contents.
- `main` is protected on `kovanica-l1`, `kovanica-web`, `kovanica-sdk`, `kovanica-apps`, and `kovanica-playground`. `.github/workflows/pr-policy.yml` gates PRs targeting `main`. Force-push and branch deletion are blocked.

## 8. Progress marking (HARD RULE)

When an agent starts work on an item listed in `docs/PLAN-2026-11.md` or `docs/PLAN-FULL-SCOPE.md`:

1. **Mark it in the same turn** you start, in the plan doc (or a one-line docs PR if the plan is on main).
2. Status must be one of:
   - `IN PROGRESS` — you have started and have not finished (cite your PR URL or the SHA you are editing).
   - `FINISHED` — the work is done (PR merged, or the deliverable exists and is cited).
3. Do not leave a plan item as open/blank while you are working on it.
4. If you stop early, leave it `IN PROGRESS` and note the blocker.
5. Do not mark `FINISHED` until the PR is merged or Toni confirms the deliverable.

This replaces the old Gazda board for tracking. If two agents claim the same item, the second stops and asks Toni.

## 9. When in doubt

Stop. Ask Toni. Do not guess a frozen value. Do not “clean up” legacy constants that are still referenced.
