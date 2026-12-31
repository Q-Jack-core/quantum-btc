# Q-BTC Node & Third-Party Service Integration Specification

This document provides source-verified protocol parameters, network endpoints, HTTP RPC specifications, and UTXO accounting guidelines for integrating **Quantum Bitcoin (Q-BTC)** into mining pools, block explorers, self-custody wallets, and automated custodial accounting systems.

> **Disclaimer:** Q-BTC is an open-source software protocol released under the MIT License. There is no corporate entity, foundation, or business development team behind it. All third-party integrations are strictly permissionless.

---

## 1. Core Protocol & Consensus Parameters

| Parameter | Specification |
| :--- | :--- |
| **Network Name** | Quantum Bitcoin |
| **Ticker Symbol** | `QBTC` (or `Q-BTC`) |
| **Network Type** | Independent Layer-1 Mainnet (PQ-SegWit UTXO Model) |
| **Codebase & Storage** | Rust (2021 Edition), RocksDB (`WriteBatch` atomic `fsync`), `libp2p` (`Noise` + `Yamux`) |
| **Signature Scheme** | NIST FIPS 204 **`ML-DSA-65`** (SPKI DER Public Key: ~`1,952` bytes; Signature: ~`3,309` bytes) |
| **PoW Algorithm** | Single-round FIPS 180-4 **`SHA-256`** over 120-byte big-endian `BlockHeader` (`hash[0..8] <= target`) |
| **Difficulty Adjustment** | Per-block **`ASERTi3-2d`** (`600s` target spacing, `43,200s` / 12h half-life, `MTP-11` + `3,600s` future clamp) |
| **Genesis Block (Height 0)** | `2026-05-17 00:00:00 UTC` (`1778976000`) — Hash: `00000039ed259365a978de048e4c3d22a75e07573035e00ef4d0f1ea1b934402` (50 QBTC genesis output provably unspendable; 100% Fair Launch: 0 Pre-mine, 0 VC, 0 Dev Tax) |
| **Maximum Supply** | `21,000,000 QBTC` (`2,100,000,000,000,000` atomic units / sats) |
| **Decimals / Atomic Unit** | `8` decimal places (`1 QBTC = 100,000,000` sats) |
| **Block Subsidy & Halving** | `50 QBTC` initial reward; halves every `210,000` blocks (~4 years) |
| **Coinbase Maturity** | `100` blocks (`COINBASE_MATURITY`) |
| **Block Limits** | `8 MiB` max physical block size (`4.5 MB` default template cap), `32,000,000 WU` max weight, `80,000` max SigOps |
| **Witness Commitment** | Dual Merkle roots (`merkle_root` + `commit_merkle_root`); strictly enforced from height `25,000` |
| **License** | MIT |

---

## 2. Address Format & Validation Rules

* **Encoding Standard:** BIP-350 **`Bech32m`**
* **Human-Readable Part (HRP):** `qbtc` (all valid mainnet addresses start with `qbtc1` and are `63` lowercase characters long).
* **Payload Derivation:** Exact **32-byte** `SHA-256` digest of the SPKI DER-encoded `ML-DSA-65` public key (`SHA256(pk_der)`). Decoders must reject any payload whose decoded byte length is not strictly `32` bytes.
* **Memo / Destination Tag:** **None.** Standard per-user deposit address generation is supported.

---

## 3. Network Ports, P2P Stack & Bootstrap Nodes

* **Default P2P Port:** TCP `8000` (configurable via `--port <PORT>`, max `50` peers).
  * Protocols: `/qbtc/1.0.0` (Identify), `/qbtc/sync/2.0.0` (64 MiB Wide-CBOR Direct Sync & `Q-BIP-152` Compact Blocks), `/qbtc/kad/1.0.0` (Kademlia DHT), Gossipsub topic `qbtc-dark-forest`.
  * *Note on Reputation Firewall:* Submitting an invalid signature (`-100` pts) or two invalid headers (`-50` pts each) triggers an automatic 2-hour peer ban.
* **Default Local HTTP RPC Port:** **`12001`** (bind address `127.0.0.1`, derived dynamically as **`p2p_port + 4001`**).

**Bootstrap DNS & Active Seed Nodes:**
* `seed.qbtc-core.org:8000` (Hardcoded automatic DNS bootstrap)
* `103.214.71.239:8000` (North America — Dallas)
* `48.103.145.123:8000` (Europe — Amsterdam)

---

## 4. Mempool Policy, Fees & Custodial Accounting Guidelines

Because post-quantum `ML-DSA-65` witnesses occupy ~`5,350 bytes` per input, custodial platforms and mining pools must account for the following protocol rules:

1. **Malleability-Free TXID:** `TXID` is computed strictly as `SHA-256(bincode(inputs, outputs))`, completely excluding `witnesses`. Transaction IDs cannot mutate prior to confirmation.
2. **Fee Policy:** Network minimum relay fee rate is `5 sats/WU` (minimum absolute relay fee `1,000 sats`). The reference wallet prices transfers deterministically at `25 sats/byte`:
   `fee_sats = (30 + 5350 * N_inputs + 100) * 25`
   *(Example: A standard 1-input, 2-output transfer pays `137,000 sats` = `0.00137000 QBTC`.)*
3. **Max Inputs per Transaction (`2.5 MB` Cap):** The wallet enforces `MAX_WALLET_TX_BYTES = 2,500,000` bytes (~**`467` inputs maximum** per single transfer). High-frequency pools or custodians should periodically consolidate small UTXOs in batches of `<= 400` inputs.
4. **No RBF & No 0-Conf Chaining:** The mempool enforces strict First-Seen-Safe rules (Replace-By-Fee is disabled) and validates inputs exclusively against **confirmed on-chain UTXOs**. Automated payout systems must wait at least **`1` block confirmation** before spending a change output from a previous transaction.
5. **Mempool TTL:** Unconfirmed transactions expire after `7,200 seconds` (2 hours) and enter an `8,192`-entry rolling tombstone filter.
6. **Recommended Deposit Confirmations:**
   * Standard deposits: `6` to `12` confirmations
   * High-value custodial credits: `20`+ confirmations
   * Newly mined Coinbase outputs: `100` confirmations (consensus-enforced)

---

## 5. Daemon Deployment (Source & Docker)

### Build from Source
```bash
git clone https://github.com/Q-Jack-core/quantum-btc.git
cd quantum-btc
RUSTFLAGS="--cfg tokio_unstable" cargo build --release
./target/release/quantum-btc --datadir ./.qbtc_data --port 8000
```

*Supported CLI Flags:*
* `--datadir <PATH>`: Storage directory for `vault/` (RocksDB) and `keystores/` (default: `./.qbtc_data`).
* `--port <PORT>`: P2P TCP port (default: `8000`; RPC automatically binds to `127.0.0.1:<PORT + 4001>`).
* `--rescan` (or `-reindex-chainstate`): Rebuilds the deterministic UTXO ledger from local historical blocks.

### Docker Deployment Note
Because the RPC server binds strictly to loopback (`127.0.0.1:12001`) for security, standard Docker bridge port publishing (`-p 12001:12001`) will not expose RPC to the host. On Linux production hosts, run with `--network host` (with host firewall blocking external access to `12001`) or place an authenticated reverse proxy inside the container network using `QBTC_RPC_TOKEN`.

---

## 6. Native HTTP REST RPC Specification (`127.0.0.1:12001`)

### Authentication & Security Environment Variables
* `QBTC_RPC_TOKEN`: When set, every request must include header `Authorization: <TOKEN>` (verified in constant time). When unset, only `Host` headers matching `127.0.0.1`, `localhost`, or `[::1]` are permitted.
* `QBTC_RPC_ALLOWED_HOSTS`: Comma-separated list of allowed `Host` names for reverse-proxy setups.
* `QBTC_RPC_CORS_ORIGINS`: Comma-separated list of allowed browser origins.

### Active Endpoints

| Method & Path | Request JSON Body | Response Summary |
| :--- | :--- | :--- |
| `GET /api/get_info` | *(None)* | `{ current_height, mempool_size, status }` |
| `POST /api/verify_target` | `{ "target": "qbtc1..." }` | `{ is_valid, exact_hex, message }` — validates `Bech32m` checksum or resolves local keystore alias |
| `POST /api/wallet_gen` | `{ "wallet_name": "vault1", "password": "..." }` | `{ success, message, address, mnemonic }` — creates AES-256-GCM encrypted keystore (`{datadir}/keystores/vault1.dat`) |
| `POST /api/wallet_restore` | `{ "wallet_name": "vault1", "mnemonic": "12 words...", "password": "..." }` | `{ success, message, address, mnemonic: null }` |
| `POST /api/wallet_unlock` | `{ "wallet_name": "vault1", "password": "..." }` | `{ success, message, address }` |
| `POST /api/get_balance` | `{ "address": "qbtc1..." }` *(or wallet alias)* | `{ address, confirmed_sats, unconfirmed_sats, pending_sats, locked_sats, recoverable_sats, spendable_utxos, max_send_sats, max_send_fee_sats, max_send_inputs }` |
| `POST /api/execute_transfer` | `{ "amount_qbtc": "10.5", "target_hex": "qbtc1...", "wallet_name": "vault1", "password": "..." }` | `{ success, message, tx_hash }` — signs with `ML-DSA-65`, validates against UTXO Actor, admits to mempool & broadcasts |
| `POST /api/tx_status` | `{ "tx_hash": "<64-char-hex>" }` | `{ "status": "PENDING" \| "UNKNOWN_OR_MINED" \| "INVALID_HASH" }` |
| `POST /api/get_block` | `{ "height": 32660 }` | Full block header (`timestamp`, `previous_hash`, `merkle_root`, `commit_merkle_root`, `nonce`, `target`) + `transactions[]` (`txid`, `inputs[]`, `outputs[{ value_sats, address_hash }]`, `is_quantum_secured`, `witness_size_bytes`). *Note: `address_hash` is the 32-byte hex `public_key_hash`, convertible 1:1 to `qbtc1...` via Bech32m (`hrp = "qbtc"`).* |
| `POST /api/get_block_template` | `{ "miner_address": "qbtc1..." }` | `{ previous_hash, current_height, target, transactions }` (Coinbase pre-inserted at index `0`) |
| `POST /api/submit_block` | `{ "block": { ... } }` | `{ success, message, tx_hash }` (`tx_hash` returns accepted block hash hex) |

### Passwords on `/api`
Unless `QBTC_RPC_PASSWORD` or `QBTC_RPC_TOKEN` is set, `/api` asks for no credentials, and the wallet password is all that guards the coins. `wallet_gen` and `wallet_restore` therefore refuse a missing or empty password. Wallets made without one by earlier versions still open for a caller on the same machine, but not for a request that shows it came through a proxy; give them one with `wallet_change_password` in the node's console, leaving the current password empty. Wallets that `createwallet` made without a passphrase can only be used through JSON-RPC. Never put `/api` behind a reverse proxy without setting credentials: the node then sees the proxy as a local caller.

`execute_transfer` takes amounts with at most 8 decimals and refuses anything else.

### Deposits With a Recovery Key
The sender of an output may name a recovery key for it. If the receiver has not moved the coins by `spendable_from_height`, the holder of that key can take them. When the key is not one of the receiving wallet's own, the coins are only safe once they have been moved, so do not credit such a deposit as it arrives:

* `getbalance`, `getreceivedbyaddress` and `listreceivedbyaddress` leave these outputs out, and payouts never spend them. `getbalances` and `getwalletinfo` report them as `recoverable` and `recoverable_balance`, `POST /api/get_balance` as `recoverable_sats`.
* `listunspent` returns them with `"safe": false`, `"recoverable_by_other": true` and a `recovery` object.
* `gettransaction`, `listtransactions` and `listsinceblock` list them under the category `recoverable` instead of `receive`.
* `POST /api/get_block`, `gettxout` and decoded transactions carry a `recovery` object on every output that has a recovery key. A gateway that scans blocks itself has to check it.
* `qbtc_claimrecoverable` moves them to the wallet's primary address. Once that transaction confirms they are ordinary coins.

### 120-Byte Block Header Wire Layout (For Custom Stratum Gateways)
```text
Bytes   0..8   : timestamp          (u64, big-endian)
Bytes   8..40  : previous_hash      ([u8; 32], raw bytes)
Bytes  40..72  : merkle_root        ([u8; 32], raw bytes)
Bytes  72..104 : commit_merkle_root ([u8; 32], raw bytes)
Bytes 104..112 : nonce              (u64, big-endian)
Bytes 112..120 : target             (u64, big-endian)
PoW Check      : u64::from_be_bytes(SHA256(header[0..120])[0..8]) <= target
```

---

## 7. Standardized `bitcoind` JSON-RPC Adapter (`ROADMAP.md` Phase 1)

While mining pools (such as `qbtc-stratum-pool` and commercial PPLNS pools) already operate natively on the REST endpoints above, an open-source **`bitcoind`-compatible JSON-RPC 2.0 translation layer** (`getblockchaininfo`, `getblock`, `getnewaddress`, `validateaddress`, `listunspent`, `gettransaction`, `sendtoaddress`, `sendmany`) is actively in development under Phase 1 of [ROADMAP.md](./ROADMAP.md) to allow zero-friction drop-in integration for standard Bitcoin accounting pipelines.

---

## 8. Official Open-Source Repositories

* **Core Node:** https://github.com/Q-Jack-core/quantum-btc
* **Desktop Vault & Full-Node GUI:** https://github.com/Q-Jack-core/qbtc-desktop/releases
* **Reference Stratum Gateway:** https://github.com/Q-Jack-core/qbtc-stratum-pool
* **Whitepaper V2.0:** [Q-BTC Whitepaper V2.0.pdf](./Q-BTC%20Whitepaper%20V2.0.pdf)
* **Technical Roadmap:** [ROADMAP.md](./ROADMAP.md)