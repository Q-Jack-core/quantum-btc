// src/rpc/bitcoind.rs
// Standard bitcoind JSON-RPC 1.0 / 2.0 protocol adapter, reorg-safe in-memory
// transaction index, blockchain/mempool queries, and offline raw-tx relay.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use bincode::Options;
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use super::RpcState;
use crate::block::{BlockHeader, BlockIndex};
use crate::mempool::blind_box::MempoolError;
use crate::network::NetworkPayload;
use crate::storage::QuantumStorage;
use crate::transaction::{OutPoint, RecoveryInfo, Transaction, TxIn, TxOut};
use crate::utxo::{DUST_LIMIT, MAX_MONEY, UtxoCommand};
use crate::wallet::QuantumWallet;

// Standard Bitcoin Core RPC error codes.
pub(super) const RPC_MISC_ERROR: i32 = -1;
pub(super) const RPC_TYPE_ERROR: i32 = -3;
pub(super) const RPC_WALLET_ERROR: i32 = -4;
pub(super) const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;
pub(super) const RPC_WALLET_INSUFFICIENT_FUNDS: i32 = -6;
pub(super) const RPC_INVALID_PARAMETER: i32 = -8;
pub(super) const RPC_CLIENT_IN_INITIAL_DOWNLOAD: i32 = -10;
pub(super) const RPC_WALLET_KEYPOOL_RAN_OUT: i32 = -12;
pub(super) const RPC_WALLET_UNLOCK_NEEDED: i32 = -13;
pub(super) const RPC_WALLET_PASSPHRASE_INCORRECT: i32 = -14;
pub(super) const RPC_WALLET_WRONG_ENC_STATE: i32 = -15;
pub(super) const RPC_WALLET_ALREADY_UNLOCKED: i32 = -17;
pub(super) const RPC_WALLET_NOT_FOUND: i32 = -18;
pub(super) const RPC_WALLET_NOT_SPECIFIED: i32 = -19;
pub(super) const RPC_DESERIALIZATION_ERROR: i32 = -22;
pub(super) const RPC_VERIFY_REJECTED: i32 = -26;
pub(super) const RPC_VERIFY_ALREADY_IN_CHAIN: i32 = -27;
pub(super) const RPC_INVALID_REQUEST: i32 = -32600;
pub(super) const RPC_METHOD_NOT_FOUND: i32 = -32601;
pub(super) const RPC_INVALID_PARAMS: i32 = -32602;
pub(super) const RPC_INTERNAL_ERROR: i32 = -32603;
pub(super) const RPC_PARSE_ERROR: i32 = -32700;

#[derive(Debug, Clone)]
pub(super) struct RpcErr {
    pub(super) code: i32,
    pub(super) message: String,
}

impl RpcErr {
    pub(super) fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
        }
    }
}

pub(super) type RpcResult = Result<Value, RpcErr>;

pub(super) struct UnlockedSession {
    pub(super) passphrase: Zeroizing<String>,
    pub(super) expires_at: Instant,
}

pub(super) fn recoveries_of(tx: &Transaction) -> Box<[(u32, RecoveryInfo)]> {
    tx.outputs
        .iter()
        .enumerate()
        .filter_map(|(vout, out)| Some((vout as u32, out.recovery.clone()?)))
        .collect()
}

/// `height` is where the output was confirmed, if it was.
pub(super) fn recovery_to_json(recovery: &RecoveryInfo, height: Option<u64>) -> Value {
    json!({
        "key_hash": hex_encode(&recovery.recovery_hash),
        "address": QuantumWallet::encode_qbtc_address(&recovery.recovery_hash),
        "delay": recovery.recovery_delay,
        "spendable_from_height": height.map(|h| crate::utxo::recoverable_from(h, recovery)),
    })
}

#[derive(Debug, Clone)]
pub(super) struct IndexedTx {
    pub(super) txid: [u8; 32],
    pub(super) height: u64,
    pub(super) block_hash: [u8; 32],
    pub(super) block_time: u64,
    pub(super) tx_index: u32,
    pub(super) is_coinbase: bool,
    pub(super) inputs: Box<[OutPoint]>,
    pub(super) outputs: Box<[(u64, [u8; 32])]>,
    /// The few outputs that name a recovery key, by position.
    pub(super) recoveries: Box<[(u32, RecoveryInfo)]>,
}

#[derive(Debug, Clone)]
pub(super) struct IndexedBlock {
    pub(super) block_hash: [u8; 32],
    pub(super) txids: Vec<[u8; 32]>,
}

#[derive(Default)]
pub(super) struct ChainTxIndex {
    pub(super) blocks: Vec<IndexedBlock>,
    pub(super) txs: HashMap<[u8; 32], IndexedTx>,
    pub(super) addr_txs: HashMap<[u8; 32], Vec<[u8; 32]>>,
}

impl ChainTxIndex {
    pub(super) fn catch_up(&mut self, storage: &QuantumStorage) {
        let chain = storage.get_chain_list();
        let min_len = self.blocks.len().min(chain.len());
        let mut common_len = min_len;
        while common_len > 0 && self.blocks[common_len - 1].block_hash != chain[common_len - 1] {
            common_len -= 1;
        }

        // Roll back orphaned fork entries (including same-height tie-breaker reorgs).
        if self.blocks.len() > common_len {
            let mut affected_addrs: HashSet<[u8; 32]> = HashSet::new();
            let mut removed_txids: HashSet<[u8; 32]> = HashSet::new();

            while self.blocks.len() > common_len {
                let popped = self.blocks.pop().unwrap();
                for txid in popped.txids.into_iter().rev() {
                    removed_txids.insert(txid);
                    if let Some(itx) = self.txs.remove(&txid) {
                        for &(_, pkh) in itx.outputs.iter() {
                            affected_addrs.insert(pkh);
                        }
                        for inp in itx.inputs.iter() {
                            if let Some(parent) = self.txs.get(&inp.tx_hash) {
                                if let Some(&(_, pkh)) = parent.outputs.get(inp.vout as usize) {
                                    affected_addrs.insert(pkh);
                                }
                            }
                        }
                    }
                }
            }

            for addr in affected_addrs {
                if let Some(list) = self.addr_txs.get_mut(&addr) {
                    list.retain(|id| !removed_txids.contains(id));
                    if list.is_empty() {
                        self.addr_txs.remove(&addr);
                    }
                }
            }
        }

        // Index newly connected blocks in core_only mode (skips cold witness reads).
        for (height, &block_hash) in chain.iter().enumerate().skip(common_len) {
            let Some(block) = storage.get_block_by_hash(&block_hash, true) else {
                break;
            };
            let block_time = block.header.timestamp;
            let mut block_txids = Vec::with_capacity(block.transactions.len());

            for (tx_idx, tx) in block.transactions.iter().enumerate() {
                let txid = tx.calculate_id();
                let is_coinbase = tx_idx == 0 || is_coinbase_tx(tx);
                let mut touched: HashSet<[u8; 32]> = HashSet::new();

                let inputs: Box<[OutPoint]> = if is_coinbase {
                    Box::new([])
                } else {
                    tx.inputs
                        .iter()
                        .map(|vin| {
                            let op = OutPoint {
                                tx_hash: vin.previous_output_hash,
                                vout: vin.vout,
                            };
                            if let Some(parent) = self.txs.get(&op.tx_hash) {
                                if let Some(&(_, pkh)) = parent.outputs.get(op.vout as usize) {
                                    touched.insert(pkh);
                                }
                            }
                            op
                        })
                        .collect::<Vec<_>>()
                        .into_boxed_slice()
                };

                let outputs: Box<[(u64, [u8; 32])]> = tx
                    .outputs
                    .iter()
                    .map(|vout| {
                        touched.insert(vout.public_key_hash);
                        (vout.value, vout.public_key_hash)
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice();

                for pkh in touched {
                    self.addr_txs.entry(pkh).or_default().push(txid);
                }

                self.txs.insert(
                    txid,
                    IndexedTx {
                        txid,
                        height: height as u64,
                        block_hash,
                        block_time,
                        tx_index: tx_idx as u32,
                        is_coinbase,
                        inputs,
                        outputs,
                        recoveries: recoveries_of(tx),
                    },
                );
                block_txids.push(txid);
            }

            self.blocks.push(IndexedBlock {
                block_hash,
                txids: block_txids,
            });
        }
    }
}

#[derive(Clone)]
pub(super) struct BitcoindRpcContext {
    pub(super) state: RpcState,
    pub(super) started_at: Instant,
    pub(super) chain_index: Arc<tokio::sync::RwLock<ChainTxIndex>>,
    pub(super) unlocked_wallets: Arc<Mutex<HashMap<String, UnlockedSession>>>,
    pub(super) wallet_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    pub(super) default_wallet: Arc<Mutex<Option<String>>>,
    pub(super) crypto_sem: Arc<tokio::sync::Semaphore>,
}

impl BitcoindRpcContext {
    pub(super) fn new(state: RpcState) -> Self {
        Self {
            state,
            started_at: Instant::now(),
            chain_index: Arc::new(tokio::sync::RwLock::new(ChainTxIndex::default())),
            unlocked_wallets: Arc::new(Mutex::new(HashMap::new())),
            wallet_locks: Arc::new(Mutex::new(HashMap::new())),
            default_wallet: Arc::new(Mutex::new(None)),
            crypto_sem: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }

    pub(super) fn wallet_mutex(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.wallet_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(name.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

pub(super) struct RpcParams {
    raw: Value,
}

impl RpcParams {
    pub(super) fn new(v: Option<Value>) -> Self {
        Self {
            raw: v.unwrap_or_else(|| Value::Array(Vec::new())),
        }
    }

    pub(super) fn get(&self, pos: usize, name: &str) -> Option<&Value> {
        match &self.raw {
            Value::Array(arr) => arr.get(pos).filter(|v| !v.is_null()),
            Value::Object(map) => map.get(name).filter(|v| !v.is_null()),
            Value::Null => None,
            other if pos == 0 => Some(other),
            _ => None,
        }
    }

    pub(super) fn req_str(&self, pos: usize, name: &str) -> Result<&str, RpcErr> {
        self.get(pos, name)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, format!("Missing or invalid string parameter '{}'", name)))
    }

    pub(super) fn opt_str(&self, pos: usize, name: &str) -> Result<Option<&str>, RpcErr> {
        match self.get(pos, name) {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .map(Some)
                .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, format!("Parameter '{}' must be a string", name))),
        }
    }

    pub(super) fn opt_bool(&self, pos: usize, name: &str, default: bool) -> Result<bool, RpcErr> {
        match self.get(pos, name) {
            None => Ok(default),
            Some(Value::Bool(b)) => Ok(*b),
            Some(Value::Number(n)) => Ok(n.as_i64().unwrap_or(0) != 0),
            Some(_) => Err(RpcErr::new(RPC_TYPE_ERROR, format!("Parameter '{}' must be a boolean", name))),
        }
    }

    pub(super) fn opt_u64(&self, pos: usize, name: &str, default: u64) -> Result<u64, RpcErr> {
        match self.get(pos, name) {
            None => Ok(default),
            Some(v) => v
                .as_u64()
                .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, format!("Parameter '{}' must be a non-negative integer", name))),
        }
    }
}

// -----------------------------------------------------------------------------
// Precision Formatting, Hex & Raw Transaction Utilities
// -----------------------------------------------------------------------------

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub(super) fn hex_decode(s: &str) -> Result<Vec<u8>, RpcErr> {
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return Err(RpcErr::new(RPC_DESERIALIZATION_ERROR, "Hex string must have even length"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16);
        let lo = (chunk[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return Err(RpcErr::new(RPC_DESERIALIZATION_ERROR, "Invalid hex character")),
        }
    }
    Ok(out)
}

pub(super) fn parse_hash32(s: &str, label: &str) -> Result<[u8; 32], RpcErr> {
    let clean = s.trim();
    if clean.len() != 64 {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, format!("{} must be a 64-character hex string", label)));
    }
    let vec = hex_decode(clean)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&vec);
    Ok(arr)
}

fn format_unsigned_sats_decimal(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    if frac == 0 {
        format!("{}.0", whole)
    } else {
        let frac_str = format!("{:08}", frac);
        let trimmed = frac_str.trim_end_matches('0');
        format!("{}.{}", whole, trimmed)
    }
}

pub(super) fn sats_to_btc_value(sats: u64) -> Value {
    let dec = format_unsigned_sats_decimal(sats);
    serde_json::from_str(&dec).unwrap_or_else(|_| json!(sats as f64 / 100_000_000.0))
}

pub(super) fn signed_sats_to_btc_value(sats: i128) -> Value {
    let neg = sats < 0;
    let abs = sats.unsigned_abs() as u64;
    let dec = if neg && abs > 0 {
        format!("-{}", format_unsigned_sats_decimal(abs))
    } else {
        format_unsigned_sats_decimal(abs)
    };
    serde_json::from_str(&dec).unwrap_or_else(|_| json!(sats as f64 / 100_000_000.0))
}

// Parses a JSON number or decimal string into exact satoshis without float drift.
// Supports both fixed decimal ("0.29", 0.29) and scientific notation (1e-05, 5.46e-06).
pub(super) fn parse_amount_to_sats(val: &Value) -> Result<u64, RpcErr> {
    let raw = match val {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return Err(RpcErr::new(RPC_TYPE_ERROR, "Invalid amount type")),
    };
    if raw.is_empty() || raw.starts_with('-') {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amount out of range"));
    }
    let s = raw.strip_prefix('+').unwrap_or(&raw);

    let (mantissa, exp_offset): (&str, i32) = if let Some(idx) = s.find(['e', 'E']) {
        let exp: i32 = s[idx + 1..]
            .parse()
            .map_err(|_| RpcErr::new(RPC_INVALID_PARAMETER, "Invalid amount exponent"))?;
        (&s[..idx], exp)
    } else {
        (s, 0)
    };

    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.chars().all(|c| c.is_ascii_digit())
        || !frac_part.chars().all(|c| c.is_ascii_digit())
    {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Invalid amount format"));
    }

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);

    // Shift decimal point by +8 (1 QBTC = 10^8 sats) plus scientific exponent.
    let shift: i32 = 8 + exp_offset - (frac_part.len() as i32);
    if shift >= 0 {
        if shift > 16 {
            return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amount out of range"));
        }
        for _ in 0..shift {
            digits.push('0');
        }
    } else {
        let cut = (-shift) as usize;
        if digits.len() < cut {
            if digits.chars().all(|c| c == '0') {
                return Ok(0);
            }
            return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amount has more than 8 decimal places"));
        }
        let split_at = digits.len() - cut;
        if digits[split_at..].chars().any(|c| c != '0') {
            return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amount has more than 8 decimal places"));
        }
        digits.truncate(split_at);
    }

    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    let sats: u64 = trimmed
        .parse()
        .map_err(|_| RpcErr::new(RPC_INVALID_PARAMETER, "Amount exceeds maximum money"))?;
    if sats > MAX_MONEY {
        return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Amount exceeds maximum money"));
    }
    Ok(sats)
}

pub(super) fn script_pubkey_hex(pubkey_hash: &[u8; 32]) -> String {
    format!("5120{}", hex_encode(pubkey_hash))
}

pub(super) fn is_coinbase_tx(tx: &Transaction) -> bool {
    tx.inputs.len() == 1 && tx.inputs[0].previous_output_hash == [0u8; 32]
}

/// Largest transaction the RPC reads: what fits in a template, which an L2
/// batch may fill. Ordinary transactions keep the wallet's limit, checked once
/// the kind is known.
const MAX_RAW_TX_BYTES: u64 =
    (crate::config::MAX_TEMPLATE_BLOCK_BYTES - crate::config::BLOCK_TEMPLATE_RESERVE_BYTES) as u64;

pub(super) fn decode_raw_tx_bytes(raw: &[u8]) -> Result<Transaction, RpcErr> {
    if raw.len() as u64 > MAX_RAW_TX_BYTES {
        return Err(RpcErr::new(RPC_DESERIALIZATION_ERROR, "Raw transaction exceeds maximum size limit"));
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_RAW_TX_BYTES)
        .deserialize::<Transaction>(raw)
        .map_err(|_| RpcErr::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))
}

pub(super) fn encode_raw_tx_hex(tx: &Transaction) -> Result<String, RpcErr> {
    let bytes = bincode::serialize(tx)
        .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, format!("TX encode failed: {}", e)))?;
    Ok(hex_encode(&bytes))
}

pub(super) fn tx_to_json(
    tx: &Transaction,
    block_meta: Option<([u8; 32], u64, u64)>, // (block_hash, confirmations, block_time)
) -> Value {
    let txid = hex_encode(&tx.calculate_id());
    let wtxid = hex_encode(&tx.calculate_witness_hash());
    let size = tx.get_physical_size() as u64;
    let weight = tx.get_weight();
    let vsize = (weight + 3) / 4;
    let coinbase = is_coinbase_tx(tx);

    let vin: Vec<Value> = tx
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| {
            if coinbase && i == 0 {
                json!({
                    "coinbase": format!("{:08x}", inp.vout),
                    "sequence": 4294967295u64,
                })
            } else {
                let mut witness_arr = Vec::new();
                if let Some(w) = tx.witnesses.get(i) {
                    if !w.signature.is_empty() || !w.public_key.is_empty() {
                        witness_arr.push(hex_encode(&w.signature));
                        witness_arr.push(hex_encode(&w.public_key));
                    }
                }
                json!({
                    "txid": hex_encode(&inp.previous_output_hash),
                    "vout": inp.vout,
                    "scriptSig": { "asm": "", "hex": "" },
                    "txinwitness": witness_arr,
                    "sequence": 4294967295u64,
                })
            }
        })
        .collect();

    let vout: Vec<Value> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(n, out)| {
            let addr = QuantumWallet::encode_qbtc_address(&out.public_key_hash);
            let spk_hex = script_pubkey_hex(&out.public_key_hash);
            let mut decoded = json!({
                "value": sats_to_btc_value(out.value),
                "value_sats": out.value,
                "n": n,
                "scriptPubKey": {
                    "asm": format!("1 {}", hex_encode(&out.public_key_hash)),
                    "hex": spk_hex,
                    "reqSigs": 1,
                    "type": "witness_v1_mldsa65",
                    "address": addr,
                    "addresses": [addr],
                }
            });
            if let Some(recovery) = &out.recovery {
                decoded["recovery"] = recovery_to_json(recovery, None);
            }
            decoded
        })
        .collect();

    let mut obj = json!({
        "txid": txid,
        "hash": wtxid,
        "version": 2,
        "size": size,
        "vsize": vsize,
        "weight": weight,
        "locktime": 0,
        "vin": vin,
        "vout": vout,
    });

    if let Some(kind) = crate::l2::kind(tx) {
        if let Some(map) = obj.as_object_mut() {
            let envelope = &tx.witnesses[tx.inputs.len()].signature;
            map.insert("l2".to_string(), json!({
                "kind": format!("{kind:?}").to_lowercase(),
                "envelope": hex_encode(envelope),
            }));
        }
    }

    if let Some((bh, confs, btime)) = block_meta {
        if let Some(map) = obj.as_object_mut() {
            map.insert("blockhash".to_string(), json!(hex_encode(&bh)));
            map.insert("confirmations".to_string(), json!(confs));
            map.insert("time".to_string(), json!(btime));
            map.insert("blocktime".to_string(), json!(btime));
        }
    }
    obj
}

// Walks headers strictly connected to the active block tip (ignoring residual
// keys left in `header_chain` by shorter-height reorgs onto higher-work chains).
fn connected_header_height(storage: &QuantumStorage, chain: &[[u8; 32]]) -> u64 {
    if chain.is_empty() {
        return 0;
    }
    let blocks = chain.len() - 1;
    let tip_hash = chain[blocks];
    let headers = storage.get_header_chain_list();
    if headers.len() <= chain.len() || headers.get(blocks) != Some(&tip_hash) {
        return blocks as u64;
    }

    let mut best_h = blocks as u64;
    let mut prev_hash = tip_hash;
    let mut prev_work = storage
        .get_block_index(&tip_hash)
        .map(|idx| idx.chain_work)
        .unwrap_or(0);

    for h in (blocks + 1)..headers.len() {
        let cand_hash = headers[h];
        let Some(idx) = storage.get_block_index(&cand_hash) else {
            break;
        };
        if idx.header.previous_hash != prev_hash
            || idx.height != h as u64
            || idx.chain_work <= prev_work
        {
            break;
        }
        best_h = h as u64;
        prev_hash = cand_hash;
        prev_work = idx.chain_work;
    }
    best_h
}

/// A tip older than this means that the node is still catching up.
const MAX_TIP_AGE_SECS: u64 = 24 * 60 * 60;

pub(super) fn is_node_in_ibd(state: &RpcState) -> bool {
    let chain = state.storage.get_chain_list();
    if chain.is_empty() {
        return false;
    }
    let validated_hash = state
        .latest_block
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .calculate_hash();
    if Some(validated_hash) != chain.last().copied() {
        return true;
    }
    let blocks = (chain.len() - 1) as u64;
    let header_height = connected_header_height(&state.storage, &chain);
    header_height > blocks.saturating_add(10)
}

pub(super) async fn sync_chain_index(ctx: &BitcoindRpcContext) {
    let (chain_len, tip_opt) = {
        let chain = ctx.state.storage.get_chain_list();
        (chain.len(), chain.last().copied())
    };
    {
        let read_guard = ctx.chain_index.read().await;
        if read_guard.blocks.len() == chain_len
            && read_guard.blocks.last().map(|b| b.block_hash) == tip_opt
        {
            return;
        }
    }

    let mut write_guard = ctx.chain_index.write().await;
    let (chain_len_recheck, tip_recheck) = {
        let chain = ctx.state.storage.get_chain_list();
        (chain.len(), chain.last().copied())
    };
    if write_guard.blocks.len() == chain_len_recheck
        && write_guard.blocks.last().map(|b| b.block_hash) == tip_recheck
    {
        return;
    }

    let storage = ctx.state.storage.clone();
    let mut taken = std::mem::take(&mut *write_guard);
    let updated = tokio::task::spawn_blocking(move || {
        taken.catch_up(&storage);
        taken
    })
    .await
    .unwrap_or_default();
    *write_guard = updated;
}

/// Admits an L2 transaction and announces it.
async fn broadcast_l2(ctx: &BitcoindRpcContext, tx: Transaction) -> Result<[u8; 32], RpcErr> {
    // Dust is refused where the sender chose the amount. The rules dictate the
    // pool's, which can be zero, and what a batch or an exodus pays out.
    let dictated = match crate::l2::kind(&tx) {
        Some(crate::l2::Kind::Batch | crate::l2::Kind::Exodus) => tx.outputs.len(),
        Some(crate::l2::Kind::Genesis) => 1,
        _ => 0,
    };
    if tx.outputs.iter().skip(dictated).any(|o| o.value < DUST_LIMIT) {
        return Err(RpcErr::new(RPC_VERIFY_REJECTED, "Output value below dust threshold (546 sats)"));
    }
    let txid = tx.calculate_id();
    let storage = ctx.state.storage.clone();
    let next_height = move || storage.get_chain_list().len() as u64;
    use crate::l2::pool::{admit, Refusal};
    match admit(&ctx.state.utxo_tx, &ctx.state.mempool, next_height, tx).await {
        Ok(_) => {
            let _ = ctx.state.p2p_tx.send(NetworkPayload::TransactionInv(txid)).await;
            Ok(txid)
        }
        Err(Refusal::Mempool(MempoolError::AlreadyExists)) => {
            Err(RpcErr::new(RPC_VERIFY_ALREADY_IN_CHAIN, "Transaction already in mempool"))
        }
        Err(Refusal::Unavailable) => Err(RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor unavailable")),
        Err(e) => Err(RpcErr::new(RPC_VERIFY_REJECTED, e.to_string())),
    }
}

/// What a sequencer or an exiting user needs to know to build a transaction.
async fn l2_info(ctx: &BitcoindRpcContext) -> RpcResult {
    let (state, pool_sats) = l2_state(ctx).await?;
    let active_at = crate::config::L2_ACTIVATION_HEIGHT;
    let mut info = json!({
        "activation_height": if active_at == u64::MAX { Value::Null } else { json!(active_at) },
        "started": state.meta.is_some(),
        "force_bond_sats": crate::l2::rules::FORCE_BOND,
        "force_window": crate::l2::state::FORCE_WINDOW,
        "root_window": crate::l2::state::ROOT_WINDOW,
        "deposit_expiry": crate::l2::rules::DEPOSIT_EXPIRY,
    });
    if let (Some(meta), Some(map)) = (state.meta, info.as_object_mut()) {
        let outpoint = |op: &crate::transaction::OutPoint| {
            json!({ "txid": hex_encode(&op.tx_hash), "vout": op.vout })
        };
        map.insert("root".into(), json!(hex_encode(&meta.root)));
        map.insert("batch_no".into(), json!(meta.batch_no));
        map.insert("next_index".into(), json!(meta.next_index));
        map.insert("pool".into(), outpoint(&meta.pool));
        map.insert("pool_sats".into(), json!(pool_sats));
        map.insert("frozen_at".into(), json!(meta.frozen_at));
        let force: Vec<Value> = meta
            .force
            .iter()
            .map(|(index, f)| {
                json!({
                    "account": index,
                    "counter": f.counter,
                    "owner_pkh": hex_encode(&f.owner_pkh),
                    "deadline": f.deadline,
                    "ticket": outpoint(&f.ticket),
                })
            })
            .collect();
        map.insert("force".into(), json!(force));
        let window: Vec<Value> = meta
            .window
            .iter()
            .map(|(root, last)| json!({ "root": hex_encode(root), "last_block": last }))
            .collect();
        map.insert("recent_roots".into(), json!(window));
    }
    Ok(info)
}

async fn l2_state(
    ctx: &BitcoindRpcContext,
) -> Result<(crate::l2::state::L2State, u64), RpcErr> {
    let (resp, answer) = tokio::sync::oneshot::channel();
    ctx.state
        .utxo_tx
        .send(UtxoCommand::GetL2 { resp })
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor channel closed"))?;
    answer.await.map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor response dropped"))
}

pub(super) async fn broadcast_verified_tx(
    ctx: &BitcoindRpcContext,
    tx: Transaction,
    pre_verified: bool,
) -> Result<[u8; 32], RpcErr> {
    if is_node_in_ibd(&ctx.state) {
        return Err(RpcErr::new(
            RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "Node is synchronizing blocks; transaction broadcast temporarily disabled",
        ));
    }
    if crate::l2::is_l2(&tx) {
        return broadcast_l2(ctx, tx).await;
    }
    if !tx.is_well_formed() {
        return Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            "Transaction must have one ML-DSA-65 witness per input",
        ));
    }
    if tx.get_physical_size() as u64 > crate::config::MAX_WALLET_TX_BYTES {
        return Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            "Transaction exceeds maximum relay size",
        ));
    }
    if tx.outputs.is_empty() {
        return Err(RpcErr::new(RPC_VERIFY_REJECTED, "Transaction has no outputs"));
    }

    let mut out_total: u64 = 0;
    for out in &tx.outputs {
        if out.value < DUST_LIMIT {
            return Err(RpcErr::new(RPC_VERIFY_REJECTED, "Output value below dust threshold (546 sats)"));
        }
        if out.value > MAX_MONEY {
            return Err(RpcErr::new(RPC_VERIFY_REJECTED, "Output value exceeds maximum money"));
        }
        out_total = out_total
            .checked_add(out.value)
            .filter(|&s| s <= MAX_MONEY)
            .ok_or_else(|| RpcErr::new(RPC_VERIFY_REJECTED, "Total output value overflow"))?;
    }

    let txid = tx.calculate_id();
    if !pre_verified {
        let _permit = ctx
            .crypto_sem
            .acquire()
            .await
            .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "Verification semaphore closed"))?;
        let tx_check = tx.clone();
        let msg_hash = txid;
        let sig_ok = tokio::task::spawn_blocking(move || {
            (0..tx_check.inputs.len())
                .into_par_iter()
                .all(|i| tx_check.verify_witness(i, &msg_hash))
        })
        .await
        .unwrap_or(false);

        if !sig_ok {
            return Err(RpcErr::new(
                RPC_VERIFY_REJECTED,
                "Mandatory ML-DSA-65 signature verification failed",
            ));
        }
    }

    let eval_height = ctx.state.storage.get_chain_list().len() as u64;
    let (val_tx, val_rx) = tokio::sync::oneshot::channel();
    ctx.state
        .utxo_tx
        .send(UtxoCommand::ValidateMempoolTx {
            tx: tx.clone(),
            current_height: eval_height,
            crypto_pre_verified: true,
            resp: val_tx,
        })
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor channel closed"))?;

    let exact_fee = val_rx
        .await
        .map_err(|_| RpcErr::new(RPC_INTERNAL_ERROR, "UTXO actor response dropped"))?
        .map_err(|e| RpcErr::new(RPC_VERIFY_REJECTED, e))?;

    if exact_fee < 1000 {
        return Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            format!("min relay fee not met ({} < 1000 sats)", exact_fee),
        ));
    }

    let admit_res = ctx
        .state
        .mempool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .add_transaction(tx, exact_fee);

    match admit_res {
        Ok(()) => {
            let _ = ctx
                .state
                .p2p_tx
                .send(NetworkPayload::TransactionInv(txid))
                .await;
            Ok(txid)
        }
        Err(MempoolError::AlreadyExists) => Err(RpcErr::new(
            RPC_VERIFY_ALREADY_IN_CHAIN,
            "Transaction already in mempool",
        )),
        Err(MempoolError::DoubleSpendDetected) => Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            "txn-mempool-conflict (double-spend detected)",
        )),
        Err(MempoolError::FeeTooLow) => Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            "mempool min fee not met",
        )),
        Err(e) => Err(RpcErr::new(
            RPC_VERIFY_REJECTED,
            format!("Mempool rejected transaction: {:?}", e),
        )),
    }
}

// -----------------------------------------------------------------------------
// HTTP Entrypoints & JSON-RPC 1.0 / 2.0 Single + Batch Dispatcher
// -----------------------------------------------------------------------------

pub(super) async fn handle_jsonrpc_root(
    State(ctx): State<BitcoindRpcContext>,
    body: Bytes,
) -> Response {
    process_jsonrpc_payload(ctx, None, body).await
}

pub(super) async fn handle_jsonrpc_wallet(
    State(ctx): State<BitcoindRpcContext>,
    Path(wallet_name): Path<String>,
    body: Bytes,
) -> Response {
    process_jsonrpc_payload(ctx, Some(wallet_name), body).await
}

fn json_http_response(payload: Value) -> Response {
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response()
}

fn format_rpc_reply(id: Value, result: RpcResult) -> Value {
    match result {
        Ok(res) => json!({ "result": res, "error": Value::Null, "id": id }),
        Err(err) => json!({
            "result": Value::Null,
            "error": { "code": err.code, "message": err.message },
            "id": id,
        }),
    }
}

async fn process_jsonrpc_payload(
    ctx: BitcoindRpcContext,
    url_wallet: Option<String>,
    body: Bytes,
) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return json_http_response(format_rpc_reply(
                Value::Null,
                Err(RpcErr::new(RPC_PARSE_ERROR, "Parse error")),
            ));
        }
    };

    match parsed {
        Value::Array(batch) => {
            if batch.is_empty() || batch.len() > 256 {
                return json_http_response(format_rpc_reply(
                    Value::Null,
                    Err(RpcErr::new(RPC_INVALID_REQUEST, "Invalid batch size")),
                ));
            }
            let mut replies = Vec::with_capacity(batch.len());
            for item in batch {
                replies.push(execute_one_jsonrpc(&ctx, url_wallet.as_deref(), item).await);
            }
            json_http_response(Value::Array(replies))
        }
        single => json_http_response(execute_one_jsonrpc(&ctx, url_wallet.as_deref(), single).await),
    }
}

async fn execute_one_jsonrpc(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    req: Value,
) -> Value {
    let Some(obj) = req.as_object() else {
        return format_rpc_reply(
            Value::Null,
            Err(RpcErr::new(RPC_INVALID_REQUEST, "Invalid Request")),
        );
    };
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return format_rpc_reply(
            id,
            Err(RpcErr::new(RPC_INVALID_REQUEST, "Missing method name")),
        );
    };
    let params = RpcParams::new(obj.get("params").cloned());
    let res = dispatch_method(ctx, url_wallet, method, &params).await;
    format_rpc_reply(id, res)
}

// -----------------------------------------------------------------------------
// Chain, Block, Mempool & RawTx Method Implementations
// -----------------------------------------------------------------------------

fn target_to_difficulty(target: u64) -> f64 {
    (0x0000_0000_FFFF_FFFFu64 as f64) / (target.max(1) as f64)
}

fn compute_median_time(storage: &QuantumStorage, start_hash: &[u8; 32]) -> u64 {
    let mut ts = Vec::with_capacity(11);
    let mut cur = *start_hash;
    for _ in 0..11 {
        if cur == [0u8; 32] {
            break;
        }
        if let Some(idx) = storage.get_block_index(&cur) {
            ts.push(idx.header.timestamp);
            cur = idx.header.previous_hash;
        } else {
            break;
        }
    }
    if ts.is_empty() {
        return 0;
    }
    ts.sort_unstable();
    ts[ts.len() / 2]
}

fn header_to_json(
    storage: &QuantumStorage,
    chain: &[[u8; 32]],
    hash: &[u8; 32],
    header: &BlockHeader,
    idx_opt: Option<&BlockIndex>,
    tx_count: usize,
) -> Value {
    let tip_height = chain.len().saturating_sub(1) as u64;
    let (height, chain_work, confirmations): (u64, u128, i64) = match idx_opt {
        Some(idx) => {
            let h = idx.height;
            let on_main = (h as usize) < chain.len() && chain[h as usize] == *hash;
            let confs = if on_main {
                (tip_height.saturating_sub(h) + 1) as i64
            } else {
                -1
            };
            (h, idx.chain_work, confs)
        }
        None => (0, 0, 1),
    };

    let next_hash = if confirmations > 0 && ((height as usize) + 1) < chain.len() {
        Some(hex_encode(&chain[(height as usize) + 1]))
    } else {
        None
    };

    let mut obj = json!({
        "hash": hex_encode(hash),
        "confirmations": confirmations,
        "height": height,
        "version": 1,
        "versionHex": "00000001",
        "merkleroot": hex_encode(&header.merkle_root),
        "commitmerkleroot": hex_encode(&header.commit_merkle_root),
        "time": header.timestamp,
        "mediantime": compute_median_time(storage, hash),
        "nonce": header.nonce,
        "bits": format!("{:016x}", header.target),
        "target": header.target,
        "difficulty": target_to_difficulty(header.target),
        "chainwork": format!("{:064x}", chain_work),
        "nTx": tx_count,
    });

    if let Some(map) = obj.as_object_mut() {
        if header.previous_hash != [0u8; 32] {
            map.insert(
                "previousblockhash".to_string(),
                json!(hex_encode(&header.previous_hash)),
            );
        }
        if let Some(nh) = next_hash {
            map.insert("nextblockhash".to_string(), json!(nh));
        }
    }
    obj
}

async fn dispatch_method(
    ctx: &BitcoindRpcContext,
    url_wallet: Option<&str>,
    method: &str,
    params: &RpcParams,
) -> RpcResult {
    match method {
        "ping" => Ok(Value::Null),
        "uptime" => Ok(json!(ctx.started_at.elapsed().as_secs())),
        "help" => Ok(json!(
            "Q-BTC v2.7.1 bitcoind JSON-RPC compatibility layer. Supported groups: blockchain, mempool, rawtransactions, wallet."
        )),

        "getblockcount" => {
            let count = ctx.state.storage.get_chain_list().len().saturating_sub(1) as u64;
            Ok(json!(count))
        }

        "getbestblockhash" => {
            let chain = ctx.state.storage.get_chain_list();
            let tip = chain.last().copied().unwrap_or([0u8; 32]);
            Ok(json!(hex_encode(&tip)))
        }

        "getdifficulty" => {
            let target = ctx
                .state
                .latest_block
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .header
                .target;
            Ok(json!(target_to_difficulty(target)))
        }

        "getblockchaininfo" => {
            let chain = ctx.state.storage.get_chain_list();
            let blocks = chain.len().saturating_sub(1) as u64;
            let header_height = connected_header_height(&ctx.state.storage, &chain);
            let tip_hash = chain.last().copied().unwrap_or([0u8; 32]);
            let tip_idx = ctx.state.storage.get_block_index(&tip_hash);
            let (tip_time, tip_target, chain_work) = match &tip_idx {
                Some(idx) => (idx.header.timestamp, idx.header.target, idx.chain_work),
                None => {
                    let b = ctx.state.latest_block.lock().unwrap_or_else(|e| e.into_inner());
                    (b.header.timestamp, b.header.target, 0u128)
                }
            };
            // Headers and blocks arrive together, so a node far behind the network
            // still has a block for every header it knows. The age of the tip
            // tells. Reported only: payouts and mining do not stop on it.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let ibd = is_node_in_ibd(&ctx.state) || tip_time.saturating_add(MAX_TIP_AGE_SECS) < now;
            let progress = if header_height == 0 {
                1.0
            } else {
                (blocks as f64 / header_height as f64).clamp(0.0, 1.0)
            };

            Ok(json!({
                "chain": "main",
                "blocks": blocks,
                "headers": header_height,
                "bestblockhash": hex_encode(&tip_hash),
                "difficulty": target_to_difficulty(tip_target),
                "time": tip_time,
                "mediantime": compute_median_time(&ctx.state.storage, &tip_hash),
                "verificationprogress": progress,
                "initialblockdownload": ibd,
                "chainwork": format!("{:064x}", chain_work),
                "size_on_disk": 0,
                "pruned": false,
                "warnings": "",
            }))
        }

        "getblockhash" => {
            let height = params
                .get(0, "height")
                .and_then(Value::as_u64)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing block height"))?;
            let chain = ctx.state.storage.get_chain_list();
            let hash = chain
                .get(height as usize)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
            Ok(json!(hex_encode(hash)))
        }

        "getblockheader" => {
            let bh = parse_hash32(params.req_str(0, "blockhash")?, "blockhash")?;
            let verbose = params.opt_bool(1, "verbose", true)?;
            let idx = ctx.state.storage.get_block_index(&bh);
            let header = idx
                .as_ref()
                .map(|i| i.header.clone())
                .or_else(|| ctx.state.storage.get_header(&bh))
                .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;

            if !verbose {
                let raw = bincode::serialize(&header)
                    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?;
                return Ok(json!(hex_encode(&raw)));
            }
            let chain = ctx.state.storage.get_chain_list();
            let tx_count = ctx
                .state
                .storage
                .get_block_by_hash(&bh, true)
                .map(|b| b.transactions.len())
                .unwrap_or(0);
            Ok(header_to_json(
                &ctx.state.storage,
                &chain,
                &bh,
                &header,
                idx.as_ref(),
                tx_count,
            ))
        }

        "getblock" => {
            let chain = ctx.state.storage.get_chain_list();
            let bh = match params.get(0, "blockhash") {
                Some(Value::Number(n)) => {
                    let h = n.as_u64().ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Invalid block height"))?;
                    *chain
                        .get(h as usize)
                        .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Block height out of range"))?
                }
                _ => parse_hash32(params.req_str(0, "blockhash")?, "blockhash")?,
            };
            let verbosity: u64 = match params.get(1, "verbosity").or_else(|| params.get(1, "verbose")) {
                None => 1,
                Some(Value::Bool(b)) => u64::from(*b),
                Some(v) => v
                    .as_u64()
                    .ok_or_else(|| RpcErr::new(RPC_TYPE_ERROR, "Invalid verbosity parameter"))?,
            };

            let core_only = verbosity == 1;
            let block = ctx
                .state
                .storage
                .get_block_by_hash(&bh, core_only)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;

            if verbosity == 0 {
                let raw = bincode::serialize(&block)
                    .map_err(|e| RpcErr::new(RPC_INTERNAL_ERROR, e.to_string()))?;
                return Ok(json!(hex_encode(&raw)));
            }

            let idx = ctx.state.storage.get_block_index(&bh);
            let mut obj = header_to_json(
                &ctx.state.storage,
                &chain,
                &bh,
                &block.header,
                idx.as_ref(),
                block.transactions.len(),
            );
            let confs = obj.get("confirmations").and_then(Value::as_i64).unwrap_or(1).max(0) as u64;
            let size = block.get_physical_size();
            let weight = block.get_block_weight();

            if let Some(map) = obj.as_object_mut() {
                map.insert("size".to_string(), json!(size));
                map.insert("strippedsize".to_string(), json!(size));
                map.insert("weight".to_string(), json!(weight));
                if verbosity == 1 {
                    let txids: Vec<String> = block
                        .transactions
                        .iter()
                        .map(|t| hex_encode(&t.calculate_id()))
                        .collect();
                    map.insert("tx".to_string(), json!(txids));
                } else {
                    let txs: Vec<Value> = block
                        .transactions
                        .iter()
                        .map(|t| tx_to_json(t, Some((bh, confs, block.header.timestamp))))
                        .collect();
                    map.insert("tx".to_string(), json!(txs));
                }
            }
            Ok(obj)
        }

        "getnetworkinfo" => {
            let min_fee_per_kb = crate::config::MIN_RELAY_FEE_RATE * 4 * 1000;
            Ok(json!({
                "version": 207000,
                "subversion": "/Q-BTC:2.7.1(ML-DSA-65)/",
                "protocolversion": 70016,
                "localservices": "0000000000000409",
                "localrelay": true,
                "timeoffset": 0,
                "networkactive": true,
                "connections": 8,
                "relayfee": sats_to_btc_value(min_fee_per_kb),
                "incrementalfee": sats_to_btc_value(min_fee_per_kb),
                "warnings": "",
            }))
        }

        "getmininginfo" => {
            let blocks = ctx.state.storage.get_chain_list().len().saturating_sub(1) as u64;
            let target = ctx
                .state
                .latest_block
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .header
                .target;
            let pooled = ctx
                .state
                .mempool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tx_pool
                .len();
            let diff = target_to_difficulty(target);
            Ok(json!({
                "blocks": blocks,
                "difficulty": diff,
                "networkhashps": (diff * 4_294_967_296.0) / 600.0,
                "pooledtx": pooled,
                "chain": "main",
                "warnings": "",
            }))
        }

        "getmempoolinfo" => {
            let (size, weight) = {
                let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
                (mp.tx_pool.len(), mp.current_weight)
            };
            let min_fee_per_kb = crate::config::MIN_RELAY_FEE_RATE * 4 * 1000;
            Ok(json!({
                "loaded": true,
                "size": size,
                "bytes": weight,
                "usage": weight,
                "total_fee": 0.0,
                "maxmempool": crate::mempool::blind_box::QuantumMempool::MAX_MEMPOOL_WEIGHT,
                "mempoolminfee": sats_to_btc_value(min_fee_per_kb),
                "minrelaytxfee": sats_to_btc_value(min_fee_per_kb),
                "unbroadcastcount": 0,
            }))
        }

        "getrawmempool" => {
            let verbose = params.opt_bool(0, "verbose", false)?;
            let height = ctx.state.storage.get_chain_list().len().saturating_sub(1) as u64;
            let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
            if !verbose {
                let list: Vec<String> = mp.tx_pool.keys().map(|h| hex_encode(h)).collect();
                return Ok(json!(list));
            }
            let mut map = serde_json::Map::with_capacity(mp.tx_pool.len());
            for (hash, entry) in &mp.tx_pool {
                let vsize = (entry.weight + 3) / 4;
                let wtxid = hex_encode(&entry.tx.calculate_witness_hash());
                let fee_val = sats_to_btc_value(entry.fee);
                map.insert(
                    hex_encode(hash),
                    json!({
                        "vsize": vsize,
                        "weight": entry.weight,
                        "fee": fee_val.clone(),
                        "modifiedfee": fee_val.clone(),
                        "time": entry.timestamp,
                        "height": height,
                        "descendantcount": 1,
                        "descendantsize": vsize,
                        "ancestorcount": 1,
                        "ancestorsize": vsize,
                        "wtxid": wtxid,
                        "fees": { "base": fee_val },
                    }),
                );
            }
            Ok(Value::Object(map))
        }

        "estimatesmartfee" => {
            let blocks = params.opt_u64(0, "conf_target", 6)?.max(1);
            // Recommended rate matching Q-BTC wallet fee tier (25 sats/byte => 25,000 sats/kvB).
            let feerate_kvb = crate::config::MIN_RELAY_FEE_RATE * 5 * 1000;
            Ok(json!({
                "feerate": sats_to_btc_value(feerate_kvb),
                "blocks": blocks,
            }))
        }

        "gettxout" => {
            let txid = parse_hash32(params.req_str(0, "txid")?, "txid")?;
            let vout = params.opt_u64(1, "n", 0)? as u32;
            let include_mempool = params.opt_bool(2, "include_mempool", true)?;

            let chain = ctx.state.storage.get_chain_list();
            let best_hash = chain.last().copied().unwrap_or([0u8; 32]);
            let current_height = chain.len() as u64;

            if include_mempool {
                let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
                if mp.spent_outpoints.contains(&(txid, vout)) {
                    return Ok(Value::Null);
                }
                if let Some(entry) = mp.tx_pool.get(&txid) {
                    if let Some(out) = entry.tx.outputs.get(vout as usize) {
                        let addr = QuantumWallet::encode_qbtc_address(&out.public_key_hash);
                        let mut found = json!({
                            "bestblock": hex_encode(&best_hash),
                            "confirmations": 0,
                            "value": sats_to_btc_value(out.value),
                            "scriptPubKey": {
                                "asm": format!("1 {}", hex_encode(&out.public_key_hash)),
                                "hex": script_pubkey_hex(&out.public_key_hash),
                                "type": "witness_v1_mldsa65",
                                "address": addr,
                                "addresses": [addr],
                            },
                            "coinbase": false,
                        });
                        if let Some(recovery) = &out.recovery {
                            found["recovery"] = recovery_to_json(recovery, None);
                        }
                        return Ok(found);
                    }
                }
            }

            let op = OutPoint { tx_hash: txid, vout };
            let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .utxo_tx
                .send(UtxoCommand::GetUtxos {
                    outpoints: vec![op.clone()],
                    resp: resp_tx,
                })
                .await;

            let map = resp_rx.await.unwrap_or_default();
            let Some(rec) = map.get(&op) else {
                return Ok(Value::Null);
            };
            let confs = current_height.saturating_sub(rec.height).max(1);
            let addr = QuantumWallet::encode_qbtc_address(&rec.output.public_key_hash);
            let mut found = json!({
                "bestblock": hex_encode(&best_hash),
                "confirmations": confs,
                "value": sats_to_btc_value(rec.output.value),
                "scriptPubKey": {
                    "asm": format!("1 {}", hex_encode(&rec.output.public_key_hash)),
                    "hex": script_pubkey_hex(&rec.output.public_key_hash),
                    "type": "witness_v1_mldsa65",
                    "address": addr,
                    "addresses": [addr],
                },
                "coinbase": rec.is_coinbase,
            });
            if let Some(recovery) = &rec.output.recovery {
                found["recovery"] = recovery_to_json(recovery, Some(rec.height));
            }
            Ok(found)
        }

        "getrawtransaction" => {
            let txid = parse_hash32(params.req_str(0, "txid")?, "txid")?;
            let verbose = match params.get(1, "verbose") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
                Some(_) => return Err(RpcErr::new(RPC_TYPE_ERROR, "Invalid verbose parameter")),
            };

            let mempool_tx = {
                let mp = ctx.state.mempool.lock().unwrap_or_else(|e| e.into_inner());
                mp.tx_pool.get(&txid).map(|e| e.tx.clone())
            };
            if let Some(tx) = mempool_tx {
                if !verbose {
                    return encode_raw_tx_hex(&tx).map(Value::String);
                }
                return Ok(tx_to_json(&tx, None));
            }

            sync_chain_index(ctx).await;
            let loc = {
                let idx = ctx.chain_index.read().await;
                idx.txs.get(&txid).cloned()
            }
            .ok_or_else(|| {
                RpcErr::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "No such mempool or blockchain transaction",
                )
            })?;

            let chain_len = ctx.state.storage.get_chain_list().len() as u64;
            let confs = chain_len.saturating_sub(loc.height);
            let block = ctx
                .state
                .storage
                .get_block_by_hash(&loc.block_hash, false)
                .ok_or_else(|| RpcErr::new(RPC_INTERNAL_ERROR, "Containing block missing from storage"))?;
            let tx = block
                .transactions
                .get(loc.tx_index as usize)
                .ok_or_else(|| RpcErr::new(RPC_INTERNAL_ERROR, "Transaction index out of bounds"))?;

            if !verbose {
                return encode_raw_tx_hex(tx).map(Value::String);
            }
            Ok(tx_to_json(tx, Some((loc.block_hash, confs, loc.block_time))))
        }

        "decoderawtransaction" => {
            let raw = hex_decode(params.req_str(0, "hexstring")?)?;
            let tx = decode_raw_tx_bytes(&raw)?;
            Ok(tx_to_json(&tx, None))
        }

        "createrawtransaction" => {
            let inputs_val = params
                .get(0, "inputs")
                .and_then(Value::as_array)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing inputs array"))?;
            let outputs_val = params
                .get(1, "outputs")
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Missing outputs parameter"))?;

            if inputs_val.is_empty() {
                return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Inputs array cannot be empty"));
            }
            let mut inputs = Vec::with_capacity(inputs_val.len());
            let mut seen_outpoints = HashSet::with_capacity(inputs_val.len());
            for item in inputs_val {
                let txid_str = item
                    .get("txid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Missing input txid"))?;
                let vout = item
                    .get("vout")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Missing input vout"))?
                    as u32;
                let prev_hash = parse_hash32(txid_str, "txid")?;
                if !seen_outpoints.insert((prev_hash, vout)) {
                    return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Duplicate input outpoint"));
                }
                inputs.push(TxIn {
                    previous_output_hash: prev_hash,
                    vout,
                });
            }

            let mut pairs: Vec<(&str, &Value)> = Vec::new();
            match outputs_val {
                Value::Object(map) => {
                    for (k, v) in map {
                        pairs.push((k.as_str(), v));
                    }
                }
                Value::Array(arr) => {
                    for elem in arr {
                        let Some(map) = elem.as_object() else {
                            return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Invalid output entry"));
                        };
                        for (k, v) in map {
                            pairs.push((k.as_str(), v));
                        }
                    }
                }
                _ => return Err(RpcErr::new(RPC_TYPE_ERROR, "Invalid outputs format")),
            }

            if pairs.is_empty() {
                return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Outputs cannot be empty"));
            }

            let mut outputs = Vec::with_capacity(pairs.len());
            let mut sum_sats: u64 = 0;
            for (addr_str, amt_val) in pairs {
                let decoded = QuantumWallet::decode_qbtc_address(addr_str).ok_or_else(|| {
                    RpcErr::new(RPC_INVALID_ADDRESS_OR_KEY, format!("Invalid QBTC address '{}'", addr_str))
                })?;
                let mut pkh = [0u8; 32];
                pkh.copy_from_slice(&decoded[..32]);
                let sats = parse_amount_to_sats(amt_val)?;
                if sats < DUST_LIMIT {
                    return Err(RpcErr::new(RPC_INVALID_PARAMETER, "Output amount below dust threshold"));
                }
                sum_sats = sum_sats
                    .checked_add(sats)
                    .filter(|&s| s <= MAX_MONEY)
                    .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Total output amount overflow"))?;
                outputs.push(TxOut {
                    value: sats,
                    public_key_hash: pkh,
                    recovery: None,
                });
            }

            let tx = Transaction {
                inputs,
                outputs,
                witnesses: Vec::new(),
            };
            encode_raw_tx_hex(&tx).map(Value::String)
        }

        "sendrawtransaction" => {
            let raw = hex_decode(params.req_str(0, "hexstring")?)?;
            let tx = decode_raw_tx_bytes(&raw)?;
            let txid = broadcast_verified_tx(ctx, tx, false).await?;
            Ok(json!(hex_encode(&txid)))
        }

        "getl2info" => l2_info(ctx).await,

        // Which accounts were already paid after a freeze.
        "getl2claimed" => {
            let accounts = params
                .get(0, "accounts")
                .and_then(Value::as_array)
                .filter(|a| a.len() <= 10_000)
                .ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMS, "Expected an array of up to 10,000 accounts"))?;
            let (state, _) = l2_state(ctx).await?;
            let claimed = accounts
                .iter()
                .map(|v| {
                    let index = v.as_u64().filter(|i| *i < crate::l2::MAX_ACCOUNTS.into());
                    let index = index.ok_or_else(|| RpcErr::new(RPC_INVALID_PARAMETER, "Not an account index"))?;
                    Ok(json!(state.is_claimed(index as u32)))
                })
                .collect::<Result<Vec<Value>, RpcErr>>()?;
            Ok(json!(claimed))
        }

        "validateaddress" => {
            let addr = params.req_str(0, "address")?.trim();
            if let Some(decoded) = QuantumWallet::decode_qbtc_address(addr) {
                let mut pkh = [0u8; 32];
                pkh.copy_from_slice(&decoded[..32]);
                let ismine = super::wallet_rpc::is_address_mine(ctx, url_wallet, &pkh);
                Ok(json!({
                    "isvalid": true,
                    "address": addr,
                    "scriptPubKey": script_pubkey_hex(&pkh),
                    "isscript": false,
                    "iswitness": true,
                    "witness_version": 1,
                    "witness_program": hex_encode(&pkh),
                    "ismine": ismine,
                }))
            } else {
                Ok(json!({ "isvalid": false }))
            }
        }

        "getsystemtime" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            Ok(json!(now))
        }

        other => super::wallet_rpc::dispatch_wallet_method(ctx, url_wallet, other, params).await,
    }
}