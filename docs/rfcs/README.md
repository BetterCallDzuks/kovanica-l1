# Kovanica RFC Catalog & Specification Index

Ovaj direktorij sadrži službenu seriju internih **RFC (Request for Comments)** tehničkih specifikacija za **Kovanica** Layer-1 blockchain.

Svi dokumenti predstavljaju **ground-truth** specifikaciju sustava i strogo su referencirani na izvorni kod u radnom prostoru (`crates/...`).

---

## 1. Master Tablica RFC Specifikacija

| RFC # | Naziv specifikacije | Status | Domena i Crate-ovi | Primarni opseg |
|---|---|---|---|---|
| [**RFC-001**](RFC-001-ARCHITECTURE-AND-SYSTEM-OVERVIEW.md) | **Kovanica Architecture & System Overview** | **Active** | Cijeli Workspace | Arhitekturni slojevi, deterministički Hybrid PoW + GHOSTDAG model ($4\text{ s}$, $K=5$), granice podsustava. |
| [**RFC-004**](RFC-004-EXECUTION-ENGINE-AND-WASMI-HOST-ENVIRONMENT.md) | **Execution Engine & Wasmi Host Environment** | **Active** | `kovanica-execution`, `kovanica-runtime`, `kovanica-common`, ugovori | Transakcijski model, `Call.value`, Wasmi mjerenje goriva (fuel), `ContractHost` sustav skrbništva (custody ledger), atomic rollback. |
| [**RFC-005**](RFC-005-STATE-COMMITMENT-PRUNING-AND-VERIFIABLE-STATE-SYNC.md) | **State Commitment, Pruning & Verifiable State Sync** | **Active** | `kovanica-storage`, `kovanica-types`, `kovanica-network` | BLAKE3 Sparse Merkle Tree (`AccountSmt`), `aux-state leaf binding` na adresi `[0xff; 32]`, rezanje povijesti (2000 state roots), snimak stanja (`KVSNSP02` / `KVSNSP01`). |
| [**RFC-006**](RFC-006-P2P-NETWORK-PROTOCOL-AND-MEMPOOL.md) | **P2P Network Protocol & Mempool Specification** | **Active** | `kovanica-network`, `kovanica-mempool` | libp2p stog (TCP, Noise, Yamux, Gossipsub v1.2), izolacija tema po lancu (`kovanica/<tag>/...`), protokol `block-sync/1.1.0`, prioritizacija po fee-rateu, RBF zamjena. |
| [**RFC-007**](RFC-007-RPC-AND-KEYSTORE-SPECIFICATION.md) | **RPC & Keystore Specification** | **Active** | `kovanica-rpc`, `kovanica-keystore`, `kovanica-types` | JSON-RPC 2.0 i WebSocket pretplate, kanonski PRO-21 format (`kvnc...dag`, 64 znaka), Keystore v2 (Argon2id + XChaCha20-Poly1305 + 0600 prava). |
| [**RFC-008**](RFC-008-NAME-REGISTRY.md) | **Name Registry Contract (`kovanica-name-registry`)** | **Active** | `kovanica-name-registry`, `kovanica-execution` | Decentralizirani registar imena, first-come pravilo, enumeracijska otpornost, normalizacija naziva. |

Kovanica pokreće isključivo **Hybrid PoW + GHOSTDAG** (`K = 5`, `4000 ms`, `KovanicaHash`) bez uloga (stakea) u konsenzusu; vidi [ADR 0003](../adr/0003-hybrid-pow-ghostdag.md).

---

## 2. Graf međuovisnosti RFC specifikacija

```mermaid
graph TD
    RFC001[RFC-001: Architecture Overview] --> RFC004[RFC-004: Execution & Wasmi Host]
    RFC001 --> RFC005[RFC-005: State Commitment & Pruning]
    RFC001 --> RFC006[RFC-006: P2P Network & Mempool]
    RFC001 --> RFC007[RFC-007: RPC & Keystore]
    RFC004 --> RFC008[RFC-008: Name Registry]
```

---

## 3. Životni ciklus i pravila izmjena RFC-a

1. **Strogo poštivanje invarijanti:**
   - Niti jedan RFC ne smije mijenjati zaključane tokenomske parametre iz [`docs/AGENT-RULES.md`](../AGENT-RULES.md) i [`docs/TOKENOMICS.md`](../TOKENOMICS.md) bez eksplicitnog odobrenja vlasnika projekta.
   - Svaka specifikacija mora očuvati determinizam izvršavanja i konsenzusa (bez ovisnosti o lokalnom satu, floating-point operacijama ili nedeterminističkim nasumičnim generatorima).
2. **Kriteriji statusa:**
   - **Draft:** Prijedlog u razradi; nije dio produkcijskog koda.
   - **Implemented (Gated):** Značajka implementirana u repozitoriju, ali zaštićena prekidačem (npr. `STATE_COMMITMENT_ACTIVE_FROM_ROUND = 500_000`).
   - **Implemented / Active:** Produkcijski aktivan kod na mreži.
   - **Superseded:** Zastarjela specifikacija zamijenjena novijim RFC-om.
