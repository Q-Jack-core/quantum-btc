# Q-BTC Technical Roadmap

Q-BTC is a fair-launch, post-quantum Proof-of-Work protocol built in Rust, with zero VC funding, no pre-mine, and no dev tax. Development follows a security-first ethos: no artificial deadlines; code ships when tested and ready.

---

## Completed Baseline (Mainnet v2.6.4)

- **Post-Quantum L1 Consensus**: Native NIST `ML-DSA-65` lattice signatures replacing vulnerable elliptic-curve cryptography.
- **Core Architecture**: Actor-driven UTXO state machine, `PQ-SegWit` witness bifurcation, `Q-BIP-152` Compact Blocks, parallel validation, and L1 delayed recovery.
- **Mining & Ecosystem**: CPU and NVIDIA CUDA GPU mining backends, open-source Stratum gateway codebase, Desktop GUI miner, and live Block Explorer (30,000+ blocks mined).

---

## Phase 1 (Current Focus): Interoperability & Infrastructure

- **`bitcoind` JSON-RPC Compatibility Layer**: Standalone adapter translating standard Bitcoin RPC calls to Q-BTC node APIs, lowering integration friction for PPLNS mining pools, wallets, and third-party platforms.
- **L1 Sync & Node Reliability**: Continuous IBD historical sync, P2P relay, and mempool stability improvements.

---

## Phase 2 (Ongoing): Open Collaboration & Tooling

- **Public Technical Workflow**: Protocol proposals, code reviews, and bug tracking coordinated openly via GitHub Issues and Pull Requests.
- **Ecosystem Tooling**: Incremental Block Explorer API upgrades and lightweight wallet interface specifications alongside community contributors.

---

## Phase 3 (Long-Term Research): Post-Quantum Scalability

- **Post-Quantum Payment Channels**: Researching off-chain state channel constructions compatible with `ML-DSA-65`.
- **Hash-Based ZK-STARKs Evolution**: Exploring quantum-resistant Layer-2 proof aggregation to compress 3.3 KB witness overhead off-chain while keeping Layer 1 monolithic and minimal.

---

*Note: Core protocol development focuses strictly on Rust infrastructure and cryptography. Community hubs, forums, media outreach, and external platform integrations are permissionless and driven autonomously by the community.*
