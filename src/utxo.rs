// src/utxo.rs
// =============================================================================
// UTXO State Management
// Implementation: Ledger State with delayed recovery logic.
// Standards: NIST FIPS 204 (Lattice-Sig) & NIST SP 800-185 (KMAC256)
// =============================================================================

use std::collections::HashMap;
use serde::{Serialize, Deserialize};
use crate::transaction::{Transaction, TxIn, TxOut, OutPoint, TxWitness};
use crate::block::Block;

// Consensus Constants
// -----------------------------------------------------------------------------
// CORE-V6: Import global consensus parameter to ensure architectural consistency.
use crate::config::COINBASE_MATURITY;

// Dust Limit
/// Absolute minimum output value (546 units). 
/// Aligns with standard P2PKH dust limit to prevent state bloat.
pub const DUST_LIMIT: u64 = 546;

/// Recovery Challenge Window: 4320 blocks (~30 days) of waiting time
/// for inheritance claims to allow primary owner intervention.
pub const RECOVERY_CHALLENGE_WINDOW: u64 = 4320; 

/// Lock TTL: 300 seconds. Prevents freezing of assets during 
/// complex lattice computations.
pub const LOCK_TTL_SECONDS: u64 = 300;

// =============================================================================
// Undo Engine
// Port of Bitcoin Core's CBlockUndo and DisconnectBlock logic.
// =============================================================================

/// Records UTXO state changes caused by a single block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoUndoLog {
    /// UTXOs that were spent by this block.
    pub spent_utxos: Vec<(OutPoint, UtxoRecord)>, 
    
    /// New UTXOs created by this block.
    pub newly_created_outpoints: Vec<OutPoint>,
}

impl UtxoUndoLog {
    pub fn new() -> Self {
        Self { spent_utxos: Vec::new(), newly_created_outpoints: Vec::new() }
    }
}

use std::collections::HashSet; //  Added for Q-SigCache

/// The atomic unit of value in the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoRecord {
    /// The core output data (Value, Public Key, Recovery Info).
    pub output: TxOut,
    /// The block height where this UTXO was confirmed or last spent.
    /// Serves as the inactivity counter for delayed recovery.
    pub height: u64,           
    pub is_coinbase: bool,
    //  Removed UtxoLockState. Concurrency handled by mempool overlay.
}

/// The first block height at which the recovery key can spend an output that was
/// confirmed at `height`.
pub fn recoverable_from(height: u64, recovery: &crate::transaction::RecoveryInfo) -> u64 {
    height.saturating_add(recovery.recovery_delay).saturating_add(RECOVERY_CHALLENGE_WINDOW)
}

/// Confirmed coins of a wallet, in satoshis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalletBalance {
    pub mature: u64,
    /// Coinbase outputs that cannot be spent yet.
    pub locked: u64,
    /// Outputs whose recovery key belongs to somebody else. In neither of the
    /// other two, and never picked to pay with.
    pub recoverable: u64,
}

impl WalletBalance {
    fn add(&mut self, record: &UtxoRecord, current_height: u64, is_ours: impl Fn(&[u8; 32]) -> bool) {
        let part = if record.output.is_recoverable_by_other(is_ours) {
            &mut self.recoverable
        } else if record.is_coinbase && current_height < record.height.saturating_add(COINBASE_MATURITY) {
            &mut self.locked
        } else {
            &mut self.mature
        };
        *part = part.saturating_add(record.output.value);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletUtxoItem {
    pub outpoint: OutPoint,
    pub record: UtxoRecord,
    pub confirmations: u64,
}

/// Manages the unspent transaction output set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoState {
    /// Map of all spendable assets.
    pub unspent_outputs: HashMap<OutPoint, UtxoRecord>,
    //  Q-SigCache to prevent ML-DSA-65 CPU exhaustion attacks.
    pub verified_tx_cache: HashSet<[u8; 32]>,
}

/// Upper bound for any single amount or sum of amounts.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Sum of output values, rejecting any value or running total above MAX_MONEY.
fn checked_output_sum(outputs: &[TxOut]) -> Result<u64, &'static str> {
    let mut sum: u64 = 0;
    for o in outputs {
        if o.value > MAX_MONEY {
            return Err("Consensus Violation: output value out of range.");
        }
        sum = sum.checked_add(o.value).filter(|s| *s <= MAX_MONEY)
            .ok_or("Consensus Violation: total output value out of range.")?;
    }
    Ok(sum)
}

/// Adds an amount to a running total with the same MAX_MONEY bound.
fn checked_money_add(total: u64, value: u64) -> Result<u64, &'static str> {
    total.checked_add(value).filter(|s| *s <= MAX_MONEY)
        .ok_or("Consensus Violation: value sum out of range.")
}

impl UtxoState {
    /// Initializes an empty UTXO state.
    pub fn new() -> Self {
        Self { 
            unspent_outputs: HashMap::new(),
            verified_tx_cache: HashSet::new(),
        }
    }

    /// Disconnects a block and restores the previous state.
    pub fn disconnect_block(&mut self, undo_log: &UtxoUndoLog) -> Result<(), &'static str> {
        // Restore spent UTXOs before removing newly created ones to preserve dependency topological order.

        // 1. Un-spend: Restore previously spent UTXOs first.
        let mut resurrected_count = 0;
        for (outpoint, record) in &undo_log.spent_utxos {
            self.unspent_outputs.insert(outpoint.clone(), record.clone());
            resurrected_count += 1;
        }
        if resurrected_count > 0 {
            println!("[INFO] UTXO: Rollback restored {} previously spent UTXOs.", resurrected_count);
        }

        // 2. Un-create: Remove newly created UTXOs.
        let mut obliterated_count = 0;
        for outpoint in &undo_log.newly_created_outpoints {
            if self.unspent_outputs.remove(outpoint).is_some() {
                obliterated_count += 1;
            }
        }
        if obliterated_count > 0 {
            println!("[INFO] UTXO: Rollback removed {} newly created UTXOs.", obliterated_count);
        }

        Ok(())
    }

    // -------------------------------------------------------------------------
    // Lock Management
    // -------------------------------------------------------------------------
    //  Lock Management removed. Physical row-level locks are deprecated
    // in favor of the stateless Mempool Overlay architecture.

    // -------------------------------------------------------------------------
    // Balance Calculation
    // -------------------------------------------------------------------------

    /// Account for pending transactions in the mempool to provide accurate balance projection.
    pub fn get_balance(&self, pubkey_hash: &[u8; 32], current_height: u64, pending_txs: &[Transaction]) -> (WalletBalance, u64) {
        let is_ours = |hash: &[u8; 32]| hash == pubkey_hash;
        let mut balance = WalletBalance::default();
        let mut pending_change = 0u64;

        let mut mempool_spent: HashSet<OutPoint> = HashSet::new();
        for tx in pending_txs {
            for input in &tx.inputs {
                mempool_spent.insert(OutPoint {
                    tx_hash: input.previous_output_hash,
                    vout: input.vout,
                });
            }
        }

        for tx in pending_txs {
            let tx_id = tx.calculate_id();
            for (vout, output) in tx.outputs.iter().enumerate() {
                if output.public_key_hash == *pubkey_hash
                    && !output.is_recoverable_by_other(is_ours)
                    && !mempool_spent.contains(&OutPoint { tx_hash: tx_id, vout: vout as u32 })
                {
                    pending_change = pending_change.saturating_add(output.value);
                }
            }
        }

        for (outpoint, record) in &self.unspent_outputs {
            if record.output.public_key_hash == *pubkey_hash && !mempool_spent.contains(outpoint) {
                balance.add(record, current_height, is_ours);
            }
        }
        // Decouple state: (Confirmed On-Chain, Pending Mempool)
        (balance, pending_change)
    }

    pub fn get_multi_balance(
        &self,
        pubkey_hashes: &HashSet<[u8; 32]>,
        current_height: u64,
        mempool_spent: &HashSet<([u8; 32], u32)>,
    ) -> WalletBalance {
        let mut balance = WalletBalance::default();

        for (outpoint, record) in &self.unspent_outputs {
            if !pubkey_hashes.contains(&record.output.public_key_hash) {
                continue;
            }
            if mempool_spent.contains(&(outpoint.tx_hash, outpoint.vout)) {
                continue;
            }
            balance.add(record, current_height, |hash| pubkey_hashes.contains(hash));
        }
        balance
    }

    pub fn get_utxos(&self, outpoints: &[OutPoint]) -> HashMap<OutPoint, UtxoRecord> {
        let mut found = HashMap::with_capacity(outpoints.len());
        for op in outpoints {
            if let Some(rec) = self.unspent_outputs.get(op) {
                found.insert(op.clone(), rec.clone());
            }
        }
        found
    }

    // -------------------------------------------------------------------------
    // UTXO Selection
    // -------------------------------------------------------------------------

    /// Selects spendable UTXOs prioritizing largest values first to minimize ML-DSA-65 signature bloat.
    /// Employs deterministic sorting to guarantee repeatable state transitions.
    pub fn get_spendable_utxos(
        &mut self, 
        pubkey_hash: &[u8; 32], 
        current_height: u64, 
        required_amount: u64,
        pending_txs: &[Transaction]
    ) -> Result<(Vec<(OutPoint, UtxoRecord)>, u64), &'static str> {
        let mut mempool_spent: HashSet<OutPoint> = HashSet::new();
        for tx in pending_txs {
            for input in &tx.inputs {
                mempool_spent.insert(OutPoint {
                    tx_hash: input.previous_output_hash,
                    vout: input.vout,
                });
            }
        }

        // Extract all valid, mature UTXOs belonging to the requested pubkey.
        let mut valid_utxos: Vec<(OutPoint, UtxoRecord)> = self.unspent_outputs
            .iter()
            .filter_map(|(op, record)| {
                if record.output.public_key_hash != *pubkey_hash
                    || record.output.is_recoverable_by_other(|hash| hash == pubkey_hash)
                {
                    return None;
                }
                if mempool_spent.contains(op) {
                    return None;
                }
                if record.is_coinbase && current_height < record.height.saturating_add(COINBASE_MATURITY) {
                    return None;
                }
                Some((op.clone(), record.clone()))
            })
            .collect();

        // Apply Largest-First coin selection strategy.
        // Tie-breaker uses tx_hash and vout to ensure deterministic selection across all nodes.
        valid_utxos.sort_by(|a, b| {
            b.1.output.value.cmp(&a.1.output.value)
                .then_with(|| a.0.tx_hash.cmp(&b.0.tx_hash))
                .then_with(|| a.0.vout.cmp(&b.0.vout))
        });

        let mut gathered_amount = 0u64;
        let mut selected = Vec::new();

        for (outpoint, record) in valid_utxos {
            gathered_amount = gathered_amount.saturating_add(record.output.value);
            selected.push((outpoint, record));

            if gathered_amount >= required_amount { 
                break; 
            }
        }

        if gathered_amount < required_amount {
            return Err("Insufficient funds.");
        }

        Ok((selected, gathered_amount))
    }

    pub fn get_multi_spendable_utxos(
        &self,
        pubkey_hashes: &HashSet<[u8; 32]>,
        current_height: u64,
        required_amount: u64,
        min_conf: u64,
        mempool_spent: &HashSet<([u8; 32], u32)>,
    ) -> Result<(Vec<(OutPoint, UtxoRecord)>, u64), &'static str> {
        if pubkey_hashes.is_empty() {
            return Err("Insufficient funds.");
        }

        let effective_min_conf = min_conf.max(1);
        let mut valid_utxos: Vec<(OutPoint, UtxoRecord)> = self.unspent_outputs
            .iter()
            .filter_map(|(op, record)| {
                if !pubkey_hashes.contains(&record.output.public_key_hash)
                    || record.output.is_recoverable_by_other(|hash| pubkey_hashes.contains(hash))
                {
                    return None;
                }
                if mempool_spent.contains(&(op.tx_hash, op.vout)) {
                    return None;
                }
                if record.is_coinbase && current_height < record.height.saturating_add(COINBASE_MATURITY) {
                    return None;
                }
                let confirmations = current_height.saturating_sub(record.height).max(1);
                if confirmations < effective_min_conf {
                    return None;
                }
                Some((op.clone(), record.clone()))
            })
            .collect();

        valid_utxos.sort_by(|a, b| {
            b.1.output.value.cmp(&a.1.output.value)
                .then_with(|| a.0.tx_hash.cmp(&b.0.tx_hash))
                .then_with(|| a.0.vout.cmp(&b.0.vout))
        });

        let mut gathered_amount = 0u64;
        let mut selected = Vec::new();

        for (outpoint, record) in valid_utxos {
            gathered_amount = gathered_amount.saturating_add(record.output.value);
            selected.push((outpoint, record));

            if gathered_amount >= required_amount {
                break;
            }
        }

        if gathered_amount < required_amount {
            return Err("Insufficient funds.");
        }

        Ok((selected, gathered_amount))
    }

    pub fn list_unspent_for_hashes(
        &self,
        pubkey_hashes: &HashSet<[u8; 32]>,
        current_height: u64,
        min_conf: u64,
        max_conf: u64,
        mempool_spent: &HashSet<([u8; 32], u32)>,
    ) -> Vec<WalletUtxoItem> {
        if pubkey_hashes.is_empty() {
            return Vec::new();
        }
        let mut items: Vec<WalletUtxoItem> = self.unspent_outputs
            .iter()
            .filter_map(|(op, record)| {
                if !pubkey_hashes.contains(&record.output.public_key_hash) {
                    return None;
                }
                if mempool_spent.contains(&(op.tx_hash, op.vout)) {
                    return None;
                }
                if record.is_coinbase && current_height < record.height.saturating_add(COINBASE_MATURITY) {
                    return None;
                }
                let confirmations = current_height.saturating_sub(record.height).max(1);
                if confirmations < min_conf || confirmations > max_conf {
                    return None;
                }
                Some(WalletUtxoItem {
                    outpoint: op.clone(),
                    record: record.clone(),
                    confirmations,
                })
            })
            .collect();

        items.sort_by(|a, b| {
            b.record.output.value.cmp(&a.record.output.value)
                .then_with(|| a.outpoint.tx_hash.cmp(&b.outpoint.tx_hash))
                .then_with(|| a.outpoint.vout.cmp(&b.outpoint.vout))
        });
        items
    }

    // -------------------------------------------------------------------------
    // Consensus Validation
    // -------------------------------------------------------------------------

    /// Validates a transaction against the ledger.
    /// Implements witness separation and delayed recovery logic.
    pub fn validate_transaction(&self, tx: &Transaction, current_height: u64, is_historical: bool) -> Result<u64, &'static str> {
        // Differentiate between strict mempool validation and historical AssumeValid.
        // Reserved hook for Layer-2 validation routing.
        if tx.inputs.is_empty() && !tx.outputs.is_empty() && tx.outputs[0].value == 0 {
            println!("[INFO] Consensus: Layer-2 validation hook triggered.");
            return Err("Layer-2 verification requires upgraded node implementation.");
        }

        // Relay policy (mempool only): exactly one witness per input. Extra
        // witnesses are dead weight that nothing verifies.
        if !tx.is_well_formed() {
            return Err("Policy: transaction must have exactly one witness per input.");
        }

        //  Dust Limit check completely stripped from Consensus Rule.
        // Relocated to network Relay Policy to prevent Hard Forks.

        let mut input_sum: u64 = 0;
        // Use the SegWit-safe TXID (Excludes Witnesses) for the message hash.
        let tx_core_hash = tx.calculate_id();
        let tx_witness_hash = if self.verified_tx_cache.is_empty() {
            [0u8; 32]
        } else {
            tx.calculate_witness_hash()
        };
        
        //  Intra-transaction double-spend tracker for Mempool.
        let mut tx_spent_tracker = std::collections::HashSet::new();

        for (i, input) in tx.inputs.iter().enumerate() {
            let outpoint = OutPoint { tx_hash: input.previous_output_hash, vout: input.vout };
            
            if !tx_spent_tracker.insert(outpoint.clone()) {
                return Err("Consensus Violation: Duplicate inputs detected within the same transaction.");
            }

            let record = self.unspent_outputs.get(&outpoint)
                .ok_or("Attempted to spend non-existent UTXO.")?;

            if record.is_coinbase {
                let maturity_height = record.height.saturating_add(COINBASE_MATURITY);
                if current_height < maturity_height {
                    return Err("Consensus Violation: Attempted to spend immature coinbase UTXO.");
                }
            }

            //  Q-SigCache optimization. Bypasses ML-DSA-65 matrices if verified in mempool.
            let owner_ok = tx.witnesses.get(i)
                .map(|w| Self::witness_key_matches_owner(w, &record.output))
                .unwrap_or(false);
            let is_primary = if tx.witnesses.is_empty() {
                if is_historical { true } else { return Err("Consensus Violation: Missing witness."); }
            } else if !owner_ok {
                false
            } else if self.verified_tx_cache.contains(&tx_witness_hash) {
                true
            } else {
                tx.verify_witness(i, &tx_core_hash)
            };
            
            if !is_primary {
                // Check if delayed recovery logic is triggered.
                if let Some(recovery) = &record.output.recovery {
                    // Logic: Only activate if (Creation Height + Delay + 30-day Window) < Current.
                    let activation_height = record.height
                        .saturating_add(recovery.recovery_delay)
                        .saturating_add(RECOVERY_CHALLENGE_WINDOW);
                    
                    if current_height < activation_height {
                        return Err("Recovery claim is still within the challenge window.");
                    }

                    // Verify recovery hash reveal in the witness.
                    if !self.verify_recovery_reveal(tx, i, &recovery.recovery_hash) {
                        return Err("Invalid recovery reveal.");
                    }
                    println!("[INFO] Consensus: Recovery claim verified for UTXO at height {}.", record.height);
                } else {
                    return Err("Invalid signature and no recovery protocol defined.");
                }
            }
            input_sum = checked_money_add(input_sum, record.output.value)?;
        }

        let output_sum = checked_output_sum(&tx.outputs)?;
        if input_sum < output_sum { return Err("Transaction outputs exceed inputs."); }
        // Calculate and return the implicit transaction fee.
        Ok(input_sum - output_sum)
    }
    
    fn witness_key_matches_owner(witness: &TxWitness, output: &TxOut) -> bool {
        use sha2::{Digest, Sha256};
        if witness.public_key.is_empty() {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(&witness.public_key);
        let computed: [u8; 32] = hasher.finalize().into();
        computed == output.public_key_hash
    }
    /// Pool transactions that can no longer be mined: one of their inputs is
    /// neither a coin nor an output of a pool transaction that can itself still be
    /// mined. The order of the pool must not matter. A reorganisation puts the
    /// transactions of the tip back first, so children come before their parents.
    pub fn mempool_ghosts(&self, pool: &[([u8; 32], Vec<TxIn>, Vec<TxOut>)]) -> Vec<[u8; 32]> {
        let outputs_of: HashMap<[u8; 32], usize> = pool.iter().map(|(id, _, outputs)| (*id, outputs.len())).collect();
        let mut children: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
        let mut ghosts: HashSet<[u8; 32]> = HashSet::new();
        let mut found = Vec::new();
        for (id, inputs, _) in pool {
            for input in inputs {
                let op = OutPoint { tx_hash: input.previous_output_hash, vout: input.vout };
                if self.unspent_outputs.contains_key(&op) {
                    continue;
                }
                match outputs_of.get(&op.tx_hash) {
                    Some(outputs) if (op.vout as usize) < *outputs => children.entry(op.tx_hash).or_default().push(*id),
                    _ => {
                        if ghosts.insert(*id) {
                            found.push(*id);
                        }
                    }
                }
            }
        }
        // What is built on a ghost is a ghost. Each transaction is visited once.
        while let Some(id) = found.pop() {
            for child in children.remove(&id).unwrap_or_default() {
                if ghosts.insert(child) {
                    found.push(child);
                }
            }
        }
        pool.iter().map(|(id, _, _)| *id).filter(|id| ghosts.contains(id)).collect()
    }

    /// Validates recovery hash reveal against the on-chain recovery data.
    fn verify_recovery_reveal(&self, tx: &Transaction, input_idx: usize, target_hash: &[u8; 32]) -> bool {
        // 1. Verify witness existence
        let witness = match tx.witnesses.get(input_idx) {
            Some(w) => w,
            None => {
                println!("[WARN] Security: Missing witness for recovery attempt.");
                return false;
            }
        };

        // 2. Block theft vector (Prevent public key substitution attack)
        // Hash the provided public key via SHA-256 and enforce absolute equality with the on-chain target_hash commitment.
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&witness.public_key);
        let computed_hash: [u8; 32] = hasher.finalize().into();

        if computed_hash != *target_hash {
            println!("[WARN] Security: Recovery hash mismatch! Blocked potential theft attempt.");
            return false;
        }

        // 3. Cryptographic proof of ownership (ML-DSA-65 signature verification)
        // Even if the attacker spoofs the public key hash, they must prove ownership via the backup post-quantum private key.
        let tx_core_hash = tx.calculate_id();
        crate::crypto::ml_dsa::verify_signature(&tx_core_hash, &witness.signature, &witness.public_key)
    }

    // -------------------------------------------------------------------------
    // State Mutation
    // -------------------------------------------------------------------------

    /// Mutates the UTXO state based on a validated block and generates an undo log.
    pub fn process_block(&mut self, block: &Block, height: u64, is_historical: bool) -> Result<UtxoUndoLog, &'static str> {
        let unique_outputs = height >= crate::config::UNIQUE_OUTPUTS_HEIGHT;
        self.process_block_with(block, height, is_historical, unique_outputs)
    }

    /// `unique_outputs` turns on the two rules described at UNIQUE_OUTPUTS_HEIGHT.
    fn process_block_with(&mut self, block: &Block, height: u64, is_historical: bool, unique_outputs: bool) -> Result<UtxoUndoLog, &'static str> {
        if block.transactions.is_empty() {
            return Err("Consensus Violation: Block contains no transactions.");
        }
        let mut undo_log = UtxoUndoLog::new();
        let mut total_fees = 0u64;

        // Phase 1 - Pre-flight Resolution & Virtual UTXO Routing
        // Solves intra-block dependencies (Child-Pays-For-Parent) and prevents CPU exhaustion.
        let mut virtual_utxo_cache: HashMap<OutPoint, UtxoRecord> = HashMap::new();
        let mut signature_tasks = Vec::new();
        //  Intra-block double-spend tracker.
        let mut in_block_spent_tracker: std::collections::HashSet<OutPoint> = std::collections::HashSet::new();

        let cache_active = !self.verified_tx_cache.is_empty();
        let mut consumed_wtxids = Vec::new();

        for (index, tx) in block.transactions.iter().enumerate() {
            let is_null_input = tx.inputs.len() == 1 && tx.inputs[0].previous_output_hash == [0u8; 32];
            let is_coinbase = index == 0;
            let tx_core_hash = tx.calculate_id();

            if is_coinbase {
                if !is_null_input { return Err("Block index 0 is not a valid coinbase transaction."); }
                // The height in vout gives every coinbase its own txid. The
                // genesis coinbase predates the rule.
                if unique_outputs && height > 0 && tx.inputs[0].vout != height as u32 {
                    return Err("Consensus Violation: Coinbase input does not carry the block height.");
                }
            } else {
                if is_null_input { return Err("Coinbase transaction detected at index > 0."); }
                
                if tx.inputs.is_empty() && !tx.outputs.is_empty() && tx.outputs[0].value == 0 {
                    return Err("Layer-2 verification requires upgraded node implementation.");
                }

                let tx_witness_hash = if cache_active {
                    let wtxid = tx.calculate_witness_hash();
                    consumed_wtxids.push(wtxid);
                    wtxid
                } else {
                    [0u8; 32]
                };

                let mut input_sum: u64 = 0;
                for (i, input) in tx.inputs.iter().enumerate() {
                    let op = OutPoint { tx_hash: input.previous_output_hash, vout: input.vout };
                    
                    //  Prevent malicious intra-block double spending (Money Printer bug).
                    if !in_block_spent_tracker.insert(op.clone()) {
                        return Err("Consensus Violation: Double spend detected within the same block.");
                    }

                    // O(1) Virtual Routing: Check historical state FIRST, then check intra-block cache.
                    let record = if let Some(rec) = self.unspent_outputs.get(&op) {
                        rec.clone()
                    } else if let Some(rec) = virtual_utxo_cache.get(&op) {
                        rec.clone()
                    } else {
                        return Err("Attempted to spend non-existent UTXO.");
                    };

                    if record.is_coinbase && height < record.height.saturating_add(COINBASE_MATURITY) {
                        return Err("Consensus Violation: Attempted to spend immature coinbase UTXO.");
                    }
                    
                    // Queue for Phase 2 parallel computation
                    signature_tasks.push((tx, i, tx_core_hash, tx_witness_hash, record.clone()));
                    input_sum = checked_money_add(input_sum, record.output.value)?;
                }

                let output_sum = checked_output_sum(&tx.outputs)?;
                if input_sum < output_sum { return Err("Transaction outputs exceed inputs."); }
                total_fees = checked_money_add(total_fees, input_sum - output_sum)?;
            }

            // Populate virtual cache for subsequent transactions in the SAME block
            for (out_idx, output) in tx.outputs.iter().enumerate() {
                let new_op = OutPoint { tx_hash: tx_core_hash, vout: out_idx as u32 };
                // Inserting over a live record would replace it, and the undo
                // log has no way to bring it back.
                if unique_outputs && self.unspent_outputs.contains_key(&new_op) {
                    return Err("Consensus Violation: Transaction would overwrite an existing unspent output.");
                }
                virtual_utxo_cache.insert(new_op, UtxoRecord {
                    output: output.clone(),
                    height,
                    is_coinbase,
                });
            }
        }

        // Pre-flight coinbase validation.
        // Ensures atomic state mutation by rejecting invalid blocks prior to Phase 2/3 execution.
        let coinbase_output_sum = checked_output_sum(&block.transactions[0].outputs)?;
        let expected_max = checked_money_add(crate::economics::CentralBank::get_block_reward(height), total_fees)?;
        if coinbase_output_sum > expected_max {
            return Err("Consensus Violation: Coinbase output value exceeds block reward plus fees.");
        }

        // Phase 2 - Absolute Concurrency (Rayon Par-Iter)
        // Executes heavy ML-DSA-65 matrices on all CPU cores simultaneously.
        use rayon::prelude::*;
        let all_signatures_valid = signature_tasks.par_iter().all(|(tx, i, tx_core_hash, tx_witness_hash, record)| {
            let owner_ok = tx.witnesses.get(*i)
                .map(|w| Self::witness_key_matches_owner(w, &record.output))
                .unwrap_or(false);
            if tx.witnesses.is_empty() {
                is_historical
            } else if owner_ok && cache_active && self.verified_tx_cache.contains(tx_witness_hash) {
                true
            } else {
                let is_primary = owner_ok && tx.verify_witness(*i, tx_core_hash);
                if !is_primary {
                    if let Some(recovery) = &record.output.recovery {
                        let activation_height = record.height
                            .saturating_add(recovery.recovery_delay)
                            .saturating_add(RECOVERY_CHALLENGE_WINDOW);
                        if height < activation_height { return false; }
                        return self.verify_recovery_reveal(tx, *i, &recovery.recovery_hash);
                    }
                    return false;
                }
                true
            }
        });

        if !all_signatures_valid {
            return Err("Consensus Violation: Invalid ML-DSA-65 signature detected in block.");
        }

        // Phase 3 - Atomic Commit
        // All cryptographic proofs passed. State is now deterministically mutated.
        for (index, tx) in block.transactions.iter().enumerate() {
            let tx_hash = tx.calculate_id();
            
            if index > 0 {
                for input in &tx.inputs {
                    let op = OutPoint { tx_hash: input.previous_output_hash, vout: input.vout };
                    if let Some(dead_utxo) = self.unspent_outputs.remove(&op) {
                        undo_log.spent_utxos.push((op, dead_utxo));
                    }
                }
            }

            for (out_idx, output) in tx.outputs.iter().enumerate() {
                let new_op = OutPoint { tx_hash, vout: out_idx as u32 };
                self.unspent_outputs.insert(new_op.clone(), UtxoRecord {
                    output: output.clone(),
                    height,
                    is_coinbase: index == 0,
                });
                undo_log.newly_created_outpoints.push(new_op);
            }
        }

        for wtxid in consumed_wtxids {
            self.verified_tx_cache.remove(&wtxid);
        }

        Ok(undo_log)
    }
}

// =============================================================================
// UTXO Actor Model (V1.2 Architecture)
// Isolated state machine to prevent concurrency deadlocks.
// Communicates strictly via channel messages. No shared mutex memory.
// =============================================================================

use tokio::sync::{mpsc, oneshot};

/// Commands sent to the UtxoActor.
pub enum UtxoCommand {
    /// Validates a real-time transaction for the Mempool. Strict signature check.
    ValidateMempoolTx {
        tx: Transaction,
        current_height: u64,
        crypto_pre_verified: bool, //  Offload heavy crypto verification
        //  Returns exact fee to enable strict relay policy in main.rs
        resp: oneshot::Sender<Result<u64, &'static str>>,
    },
    /// Validates and applies a block to the UTXO state.
    ApplyBlock {
        block: Block,
        height: u64,
        is_historical: bool,
        resp: oneshot::Sender<Result<UtxoUndoLog, &'static str>>,
    },
    /// Reverts a block's effects using the provided undo log.
    DisconnectBlock {
        undo_log: UtxoUndoLog,
        resp: oneshot::Sender<Result<(), &'static str>>,
    },
    /// Selects spendable UTXOs and locks them.
    GetSpendable {
        pubkey_hash: [u8; 32],
        current_height: u64,
        required_amount: u64,
        pending_txs: Vec<Transaction>,
        resp: oneshot::Sender<Result<(Vec<(OutPoint, UtxoRecord)>, u64), &'static str>>,
    },
    /// Calculates current balance including pending mempool transactions.
    GetBalance {
        pubkey_hash: [u8; 32],
        current_height: u64,
        pending_txs: Vec<Transaction>,
        resp: oneshot::Sender<(WalletBalance, u64)>,
    },
    /// Aggregates confirmed and immature coinbase balances across a set of addresses.
    GetMultiBalance {
        pubkey_hashes: HashSet<[u8; 32]>,
        current_height: u64,
        mempool_spent: HashSet<([u8; 32], u32)>,
        resp: oneshot::Sender<WalletBalance>,
    },
    /// Selects spendable UTXOs across a set of derived wallet addresses.
    GetMultiSpendable {
        pubkey_hashes: HashSet<[u8; 32]>,
        current_height: u64,
        required_amount: u64,
        min_conf: u64,
        mempool_spent: HashSet<([u8; 32], u32)>,
        resp: oneshot::Sender<Result<(Vec<(OutPoint, UtxoRecord)>, u64), &'static str>>,
    },
    /// Lists unspent outputs across a set of derived wallet addresses.
    ListUnspent {
        pubkey_hashes: HashSet<[u8; 32]>,
        current_height: u64,
        min_conf: u64,
        max_conf: u64,
        mempool_spent: HashSet<([u8; 32], u32)>,
        resp: oneshot::Sender<Vec<WalletUtxoItem>>,
    },
    /// Fetches specific unspent outputs by OutPoint without cloning the full table.
    GetUtxos {
        outpoints: Vec<OutPoint>,
        resp: oneshot::Sender<HashMap<OutPoint, UtxoRecord>>,
    },
    /// Extracts a deep clone of the current state snapshot for disk persistence.
    GetSnapshot {
        resp: oneshot::Sender<UtxoState>,
    },
    //  Topology-Aware Async Snapshot Reconciliation
    ReconcileMempool {
        snapshot: Vec<([u8; 32], Vec<TxIn>, Vec<TxOut>)>,
        resp: oneshot::Sender<Vec<[u8; 32]>>,
    },
}

/// The isolated UTXO processor.
pub struct UtxoActor {
    state: UtxoState,
    receiver: mpsc::Receiver<UtxoCommand>,
}

impl UtxoActor {
    pub fn new(state: UtxoState, receiver: mpsc::Receiver<UtxoCommand>) -> Self {
        Self { state, receiver }
    }

    /// Spawns the Actor loop on a dedicated blocking thread to prevent Tokio starvation.
    pub fn run(mut self) {
        std::thread::spawn(move || {
            while let Some(cmd) = self.receiver.blocking_recv() {
                match cmd {
                    UtxoCommand::ValidateMempoolTx { tx, current_height, crypto_pre_verified, resp } => {
                        let tx_hash = tx.calculate_witness_hash();
                        let mut temporary_cache = false;
                        
                        //  Inject into cache if pre-verified to bypass ML-DSA-65 in state validation
                        if crypto_pre_verified && !self.state.verified_tx_cache.contains(&tx_hash) {
                            self.state.verified_tx_cache.insert(tx_hash);
                            temporary_cache = true;
                        }

                        let validation_result = self.state.validate_transaction(&tx, current_height, false);
                        
                        if validation_result.is_ok() {
                            //  Q-SigCache stores validated WTXID to bypass future block-level ML-DSA-65 checks.
                            if self.state.verified_tx_cache.len() > 100_000 {
                                self.state.verified_tx_cache.clear(); // OOM Protection
                            }
                            self.state.verified_tx_cache.insert(tx_hash);
                        } else if temporary_cache {
                            self.state.verified_tx_cache.remove(&tx_hash); // Rollback cache on UTXO failure
                        }
                        //  Pass the exact fee directly back to main.rs
                        let _ = resp.send(validation_result);
                    }
                    UtxoCommand::ApplyBlock { block, height, is_historical, resp } => {
                        let _ = resp.send(self.state.process_block(&block, height, is_historical));
                    }
                    UtxoCommand::DisconnectBlock { undo_log, resp } => {
                        let _ = resp.send(self.state.disconnect_block(&undo_log));
                    }
                    UtxoCommand::GetSpendable { pubkey_hash, current_height, required_amount, pending_txs, resp } => {
                        let _ = resp.send(self.state.get_spendable_utxos(&pubkey_hash, current_height, required_amount, &pending_txs));
                    }
                    UtxoCommand::GetBalance { pubkey_hash, current_height, pending_txs, resp } => {
                        let _ = resp.send(self.state.get_balance(&pubkey_hash, current_height, &pending_txs));
                    }
                    UtxoCommand::GetMultiBalance { pubkey_hashes, current_height, mempool_spent, resp } => {
                        let _ = resp.send(self.state.get_multi_balance(&pubkey_hashes, current_height, &mempool_spent));
                    }
                    UtxoCommand::GetMultiSpendable { pubkey_hashes, current_height, required_amount, min_conf, mempool_spent, resp } => {
                        let _ = resp.send(self.state.get_multi_spendable_utxos(&pubkey_hashes, current_height, required_amount, min_conf, &mempool_spent));
                    }
                    UtxoCommand::ListUnspent { pubkey_hashes, current_height, min_conf, max_conf, mempool_spent, resp } => {
                        let _ = resp.send(self.state.list_unspent_for_hashes(&pubkey_hashes, current_height, min_conf, max_conf, &mempool_spent));
                    }
                    UtxoCommand::GetUtxos { outpoints, resp } => {
                        let _ = resp.send(self.state.get_utxos(&outpoints));
                    }
                    UtxoCommand::GetSnapshot { resp } => {
                        let _ = resp.send(self.state.clone());
                    }
                    UtxoCommand::ReconcileMempool { snapshot, resp } => {
                        let _ = resp.send(self.state.mempool_ghosts(&snapshot));
                    }
                }
            }
        });
    }
}




#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::transaction::{TxIn, TxOut, TxWitness};

    fn state_with_utxo(op: OutPoint) -> UtxoState {
        let mut s = UtxoState::new();
        s.unspent_outputs.insert(op, UtxoRecord {
            output: TxOut { value: 1_000, public_key_hash: [9u8; 32], recovery: None },
            height: 1,
            is_coinbase: false,
        });
        s
    }

    type PoolTx = ([u8; 32], Vec<TxIn>, Vec<TxOut>);

    fn pool_tx(from: [u8; 32], vout: u32, tag: u64) -> PoolTx {
        let inputs = vec![TxIn { previous_output_hash: from, vout }];
        let outputs = vec![TxOut { value: tag, public_key_hash: [1u8; 32], recovery: None }];
        let id = Transaction { inputs: inputs.clone(), outputs: outputs.clone(), witnesses: vec![] }.calculate_id();
        (id, inputs, outputs)
    }

    #[test]
    fn a_child_listed_before_its_parent_is_no_ghost() {
        let coin = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let parent = pool_tx(coin.tx_hash, 0, 1);
        let child = pool_tx(parent.0, 0, 2);
        let grandchild = pool_tx(child.0, 0, 3);

        // As a reorganisation leaves them: the youngest first.
        let state = state_with_utxo(coin.clone());
        assert!(state.mempool_ghosts(&[grandchild.clone(), child.clone(), parent.clone()]).is_empty());

        // An output the parent does not have is no input.
        let beyond = pool_tx(parent.0, 1, 4);
        assert_eq!(state.mempool_ghosts(&[beyond.clone(), parent.clone()]), [beyond.0]);

        // Without its coin the parent is a ghost, and so is all that is built on
        // it, in whatever order they stand. What has its own coin stays.
        let other = OutPoint { tx_hash: [6u8; 32], vout: 0 };
        let state = state_with_utxo(other.clone());
        let bystander = pool_tx(other.tx_hash, 0, 5);
        let family = HashSet::from([parent.0, child.0, grandchild.0]);
        for order in [[3, 0, 2, 1], [1, 2, 0, 3], [2, 1, 3, 0], [0, 3, 1, 2]] {
            let all = [bystander.clone(), parent.clone(), child.clone(), grandchild.clone()];
            let pool: Vec<PoolTx> = order.iter().map(|i| all[*i].clone()).collect();
            let ghosts: HashSet<[u8; 32]> = state.mempool_ghosts(&pool).into_iter().collect();
            assert_eq!(ghosts, family);
        }
    }

    #[test]
    fn a_long_chain_of_ghosts_takes_one_pass() {
        // Youngest first, the one without a coin last: the worst order.
        let mut pool: Vec<PoolTx> = Vec::new();
        let mut from = [9u8; 32];
        for n in 0..20_000 {
            let next = pool_tx(from, 0, n);
            from = next.0;
            pool.push(next);
        }
        pool.reverse();
        assert_eq!(UtxoState::new().mempool_ghosts(&pool).len(), 20_000);
    }

    /// A transaction without inputs is never valid in the pool, and looking at
    /// one must not stop the program, whatever its outputs are.
    #[test]
    fn a_transaction_without_inputs_or_outputs_is_judged_without_a_crash() {
        let op = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let state = state_with_utxo(op.clone());
        let out = |value| TxOut { value, public_key_hash: [1u8; 32], recovery: None };
        let none = Transaction { inputs: vec![], outputs: vec![], witnesses: vec![] };
        assert!(state.validate_transaction(&none, 1_000, false).unwrap_err().contains("one witness per input"));
        // The hook kept for Layer 2: no inputs and a first output of nothing.
        let hook = Transaction { inputs: vec![], outputs: vec![out(0)], witnesses: vec![] };
        assert!(state.validate_transaction(&hook, 1_000, false).unwrap_err().contains("Layer-2"));
        let minted = Transaction { inputs: vec![], outputs: vec![out(5)], witnesses: vec![] };
        assert!(state.validate_transaction(&minted, 1_000, false).unwrap_err().contains("one witness per input"));
        // With an input the hook does not apply, whether the first output is
        // nothing or there is none.
        for outputs in [vec![out(0)], vec![]] {
            let tx = Transaction {
                inputs: vec![TxIn { previous_output_hash: op.tx_hash, vout: op.vout }],
                outputs,
                witnesses: vec![TxWitness { signature: vec![0u8; 16], public_key: vec![0u8; 16] }],
            };
            let err = state.validate_transaction(&tx, 1_000, false).unwrap_err();
            assert!(err.contains("Invalid signature"), "got: {err}");
        }
    }

    /// A coin with a recovery key can be taken by that key once its delay and
    /// the challenge window have passed, and by nothing else: not a block
    /// earlier, not with another key, not with a signature that does not verify.
    #[test]
    fn a_recovery_key_takes_its_coin_after_the_window_and_nothing_else_does() {
        use crate::crypto::ml_dsa::{generate_deterministic_keypair, sign_message};
        use sha2::{Digest, Sha256};
        let (owner_pk, _) = generate_deterministic_keypair(&[1u8; 32]);
        let (backup_pk, backup_sk) = generate_deterministic_keypair(&[2u8; 32]);
        let (other_pk, other_sk) = generate_deterministic_keypair(&[3u8; 32]);
        let hash = |pk: &[u8]| -> [u8; 32] { Sha256::digest(pk).into() };

        let coin = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let (made_at, delay) = (100u64, 50u64);
        let opens = made_at + delay + RECOVERY_CHALLENGE_WINDOW;
        let mut state = UtxoState::new();
        state.unspent_outputs.insert(coin.clone(), UtxoRecord {
            output: TxOut {
                value: 10_000,
                public_key_hash: hash(&owner_pk),
                recovery: Some(crate::transaction::RecoveryInfo { recovery_hash: hash(&backup_pk), recovery_delay: delay }),
            },
            height: made_at,
            is_coinbase: false,
        });

        // The whole coin moves on, so the fee is nothing.
        let claim = |pk: &[u8], sk: &[u8]| {
            let mut tx = Transaction {
                inputs: vec![TxIn { previous_output_hash: coin.tx_hash, vout: 0 }],
                outputs: vec![TxOut { value: 10_000, public_key_hash: [9u8; 32], recovery: None }],
                witnesses: vec![],
            };
            let signature = sign_message(&tx.calculate_id(), sk);
            tx.witnesses = vec![TxWitness { signature, public_key: pk.to_vec() }];
            tx
        };
        let good = claim(&backup_pk, &backup_sk);
        let stranger = claim(&other_pk, &other_sk);
        let mut forged = good.clone();
        forged.witnesses[0].signature[0] ^= 1;

        // In the pool.
        assert!(state.validate_transaction(&good, opens - 1, false).unwrap_err().contains("challenge window"));
        assert_eq!(state.validate_transaction(&good, opens, false), Ok(0));
        assert!(state.validate_transaction(&stranger, opens, false).unwrap_err().contains("recovery reveal"));
        assert!(state.validate_transaction(&forged, opens, false).unwrap_err().contains("recovery reveal"));

        // In a block.
        let block_with = |tx: &Transaction, height: u64| {
            let coinbase = Transaction {
                inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: height as u32 }],
                outputs: vec![TxOut { value: 1, public_key_hash: [7u8; 32], recovery: None }],
                witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
            };
            Block::new([0u8; 32], vec![coinbase, tx.clone()], u64::MAX, 0)
        };
        let before = state.unspent_outputs.len();
        assert!(state.process_block(&block_with(&good, opens - 1), opens - 1, false).is_err());
        assert!(state.process_block(&block_with(&stranger, opens), opens, false).is_err());
        assert!(state.process_block(&block_with(&forged, opens), opens, false).is_err());
        assert!(state.unspent_outputs.contains_key(&coin) && state.unspent_outputs.len() == before);
        assert!(state.process_block(&block_with(&good, opens), opens, false).is_ok());
        assert!(!state.unspent_outputs.contains_key(&coin));
    }

    fn coinbase_at(height: u64, value: u64) -> Transaction {
        Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: height as u32 }],
            outputs: vec![TxOut { value, public_key_hash: [7u8; 32], recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        }
    }

    /// The miner may take the reward and the fees of the block, to the unit.
    #[test]
    fn a_coinbase_may_take_the_reward_and_the_fees_and_not_a_unit_more() {
        let height = 1_000u64;
        let reward = crate::economics::CentralBank::get_block_reward(height);
        let coin = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let state = state_with_utxo(coin.clone());
        // Spends the coin of 1000 and leaves 400 as the fee. Old blocks are
        // taken without their signatures, which keeps keys out of this test.
        let spend = Transaction {
            inputs: vec![TxIn { previous_output_hash: coin.tx_hash, vout: 0 }],
            outputs: vec![TxOut { value: 600, public_key_hash: [8u8; 32], recovery: None }],
            witnesses: vec![],
        };
        let try_block = |txs: Vec<Transaction>| {
            state.clone().process_block(&Block::new([0u8; 32], txs, u64::MAX, 0), height, true).map(|_| ())
        };
        assert_eq!(try_block(vec![coinbase_at(height, reward)]), Ok(()));
        assert!(try_block(vec![coinbase_at(height, reward + 1)]).unwrap_err().contains("exceeds block reward"));
        assert_eq!(try_block(vec![coinbase_at(height, reward + 400), spend.clone()]), Ok(()));
        assert!(try_block(vec![coinbase_at(height, reward + 401), spend]).unwrap_err().contains("exceeds block reward"));
    }

    /// What a block may carry besides ordinary spends. These are the rules as
    /// they stand, and a change to one of them changes which blocks are valid.
    #[test]
    fn odd_transactions_in_a_block_are_judged_as_they_always_were() {
        let height = 1_000u64;
        let coin = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let state = state_with_utxo(coin.clone());
        let out = |value| TxOut { value, public_key_hash: [8u8; 32], recovery: None };
        let try_block = |tx: Transaction| {
            state.clone().process_block(&Block::new([0u8; 32], vec![coinbase_at(height, 1), tx], u64::MAX, 0), height, true).map(|_| ())
        };
        let bare = |outputs: Vec<TxOut>| Transaction { inputs: vec![], outputs, witnesses: vec![] };
        let spend = |outputs: Vec<TxOut>| Transaction {
            inputs: vec![TxIn { previous_output_hash: coin.tx_hash, vout: 0 }],
            outputs,
            witnesses: vec![],
        };

        // No inputs: coins from nowhere are refused, and so is the Layer 2 hook.
        assert!(try_block(bare(vec![out(5)])).unwrap_err().contains("outputs exceed inputs"));
        assert!(try_block(bare(vec![out(0)])).unwrap_err().contains("Layer-2"));
        // Nothing in and nothing out changes nothing, and is let through.
        assert_eq!(try_block(bare(vec![])), Ok(()));
        // An input and no output: all of it is fee.
        assert_eq!(try_block(spend(vec![])), Ok(()));
        // An output of nothing is an output like any other.
        assert_eq!(try_block(spend(vec![out(0)])), Ok(()));
    }

    #[test]
    fn mempool_policy_requires_one_witness_per_input() {
        let op = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let state = state_with_utxo(op.clone());
        let w = || TxWitness { signature: vec![0u8; 16], public_key: vec![0u8; 16] };
        let base = Transaction {
            inputs: vec![TxIn { previous_output_hash: op.tx_hash, vout: op.vout }],
            outputs: vec![TxOut { value: 500, public_key_hash: [1u8; 32], recovery: None }],
            witnesses: vec![],
        };

        let mut extra = base.clone();
        extra.witnesses = vec![w(), w()];
        let err = state.validate_transaction(&extra, 1_000, false).unwrap_err();
        assert!(err.contains("one witness per input"), "got: {err}");

        // Correct count passes this check and fails later on the (fake) signature instead.
        let mut one = base.clone();
        one.witnesses = vec![w()];
        let err = state.validate_transaction(&one, 1_000, false).unwrap_err();
        assert!(!err.contains("one witness per input"), "got: {err}");
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::transaction::{TxIn, TxOut, TxWitness};

    fn out(v: u64) -> TxOut { TxOut { value: v, public_key_hash: [1u8; 32], recovery: None } }

    #[test]
    fn output_values_are_range_checked() {
        assert!(checked_output_sum(&[out(MAX_MONEY + 1)]).is_err());
        assert!(checked_output_sum(&[out(MAX_MONEY), out(1)]).is_err());
        assert!(checked_output_sum(&[out(u64::MAX), out(2)]).is_err());
        assert_eq!(checked_output_sum(&[out(10), out(20)]), Ok(30));
        // The limit itself is a valid amount.
        assert_eq!(checked_output_sum(&[out(MAX_MONEY)]), Ok(MAX_MONEY));
        assert_eq!(checked_output_sum(&[out(MAX_MONEY - 1), out(1)]), Ok(MAX_MONEY));
    }

    #[test]
    fn mempool_rejects_out_of_range_outputs() {
        use sha2::{Digest, Sha256};
        let pk = vec![7u8; 16];
        let owner: [u8; 32] = Sha256::digest(&pk).into();
        let op = OutPoint { tx_hash: [5u8; 32], vout: 0 };
        let mut s = UtxoState::new();
        s.unspent_outputs.insert(op.clone(), UtxoRecord {
            output: TxOut { value: 1_000, public_key_hash: owner, recovery: None },
            height: 1, is_coinbase: false,
        });
        let tx = Transaction {
            inputs: vec![TxIn { previous_output_hash: op.tx_hash, vout: 0 }],
            outputs: vec![out(u64::MAX), out(2)],
            witnesses: vec![TxWitness { signature: vec![], public_key: pk }],
        };
        // Pre-mark as verified so the check under test is the only thing that can fail.
        s.verified_tx_cache.insert(tx.calculate_witness_hash());
        let err = s.validate_transaction(&tx, 1_000, true).unwrap_err();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn mutated_signature_misses_verified_tx_cache_and_fails_block_validation() {
        use sha2::{Digest, Sha256};
        let (pk, sk) = crate::crypto::ml_dsa::generate_deterministic_keypair(&[42u8; 32]);
        let owner_hash: [u8; 32] = Sha256::digest(&pk).into();
        let op = OutPoint { tx_hash: [9u8; 32], vout: 0 };

        let mut base_state = UtxoState::new();
        base_state.unspent_outputs.insert(op.clone(), UtxoRecord {
            output: TxOut { value: 10_000, public_key_hash: owner_hash, recovery: None },
            height: 1,
            is_coinbase: false,
        });

        let mut valid_tx = Transaction {
            inputs: vec![TxIn { previous_output_hash: op.tx_hash, vout: op.vout }],
            outputs: vec![TxOut { value: 9_000, public_key_hash: [2u8; 32], recovery: None }],
            witnesses: vec![],
        };
        let core_hash = valid_tx.calculate_id();
        let sig = crate::crypto::ml_dsa::sign_message(&core_hash, &sk);
        valid_tx.witnesses = vec![TxWitness { signature: sig, public_key: pk.clone() }];

        // 1. Validate legitimate tx and cache its WTXID.
        assert_eq!(base_state.validate_transaction(&valid_tx, 200, false), Ok(1_000));
        let mut cached_state = base_state.clone();
        cached_state.verified_tx_cache.insert(valid_tx.calculate_witness_hash());
        let mut uncached_state = base_state.clone();

        // 2. Clone tx and corrupt only the signature bytes (TXID unchanged, WTXID changed).
        let mut tampered_tx = valid_tx.clone();
        tampered_tx.witnesses[0].signature[0] ^= 0xFF;
        assert_eq!(valid_tx.calculate_id(), tampered_tx.calculate_id());
        assert_ne!(valid_tx.calculate_witness_hash(), tampered_tx.calculate_witness_hash());
        assert!(!tampered_tx.verify_witness(0, &core_hash));

        let coinbase = Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: 200 }],
            outputs: vec![TxOut { value: 50_0000_0000, public_key_hash: [0u8; 32], recovery: None }],
            witnesses: vec![],
        };
        let bad_block = Block::new([0u8; 32], vec![coinbase.clone(), tampered_tx], 1, 0);

        // 3. Both cached and uncached paths must reject the block with the mutated signature.
        assert!(cached_state.process_block(&bad_block, 200, false).is_err());
        assert!(uncached_state.process_block(&bad_block, 200, false).is_err());

        // 4. Legitimate block still hits the WTXID cache, succeeds, and evicts the cache entry.
        let good_block = Block::new([0u8; 32], vec![coinbase, valid_tx.clone()], 1, 0);
        assert!(cached_state.process_block(&good_block, 200, false).is_ok());
        assert!(!cached_state.verified_tx_cache.contains(&valid_tx.calculate_witness_hash()));
    }

    #[test]
    fn recovery_delay_u64_max_does_not_overflow_or_bypass_window() {
        use sha2::{Digest, Sha256};
        let pk = vec![3u8; 16];
        let owner_hash: [u8; 32] = Sha256::digest(&pk).into();
        let op = OutPoint { tx_hash: [8u8; 32], vout: 0 };

        let mut state = UtxoState::new();
        state.unspent_outputs.insert(op.clone(), UtxoRecord {
            output: TxOut {
                value: 5_000,
                public_key_hash: owner_hash,
                recovery: Some(crate::transaction::RecoveryInfo {
                    recovery_hash: [0xAA; 32],
                    // Exact wrap-around value that would overflow to 0 under unchecked '+'
                    recovery_delay: u64::MAX - 100 - RECOVERY_CHALLENGE_WINDOW + 1,
                }),
            },
            height: 100,
            is_coinbase: false,
        });

        let tx = Transaction {
            inputs: vec![TxIn { previous_output_hash: op.tx_hash, vout: 0 }],
            outputs: vec![TxOut { value: 4_000, public_key_hash: [1u8; 32], recovery: None }],
            witnesses: vec![TxWitness { signature: vec![0u8; 16], public_key: vec![9u8; 16] }],
        };

        let err = state.validate_transaction(&tx, 28_000, false).unwrap_err();
        assert!(err.contains("challenge window"), "got: {err}");
    }

    #[test]
    fn multi_address_utxo_selection_and_spend_validation() {
        let phrase = bip39::Mnemonic::from_entropy(&[0x55u8; 16]).unwrap().to_string();
        let wallet = crate::wallet::QuantumWallet::restore_from_mnemonic(&phrase).unwrap();

        let e0 = wallet.derive_public_entry_at(0).unwrap();
        let e1 = wallet.derive_public_entry_at(1).unwrap();
        let e2 = wallet.derive_public_entry_at(2).unwrap();

        let mut hash_to_idx = HashMap::new();
        hash_to_idx.insert(e0.pubkey_hash, 0u32);
        hash_to_idx.insert(e1.pubkey_hash, 1u32);
        hash_to_idx.insert(e2.pubkey_hash, 2u32);
        let watched: HashSet<[u8; 32]> = hash_to_idx.keys().copied().collect();

        let mut state = UtxoState::new();
        let op1 = OutPoint { tx_hash: [1u8; 32], vout: 0 };
        let op2 = OutPoint { tx_hash: [2u8; 32], vout: 1 };
        state.unspent_outputs.insert(
            op1.clone(),
            UtxoRecord {
                output: TxOut { value: 30_0000_0000, public_key_hash: e1.pubkey_hash, recovery: None },
                height: 10,
                is_coinbase: false,
            },
        );
        state.unspent_outputs.insert(
            op2.clone(),
            UtxoRecord {
                output: TxOut { value: 80_0000_0000, public_key_hash: e2.pubkey_hash, recovery: None },
                height: 12,
                is_coinbase: false,
            },
        );
        state.unspent_outputs.insert(
            OutPoint { tx_hash: [3u8; 32], vout: 0 },
            UtxoRecord {
                output: TxOut { value: 50_0000_0000, public_key_hash: e0.pubkey_hash, recovery: None },
                height: 50,
                is_coinbase: true,
            },
        );

        let looked_up = state.get_utxos(&[op1.clone(), OutPoint { tx_hash: [9u8; 32], vout: 0 }]);
        assert_eq!(looked_up.len(), 1);
        assert_eq!(looked_up.get(&op1).unwrap().output.value, 30_0000_0000);

        let eval_height = 100;
        let empty_spent = HashSet::new();
        let WalletBalance { mature, locked, .. } = state.get_multi_balance(&watched, eval_height, &empty_spent);
        assert_eq!(mature, 110_0000_0000);
        assert_eq!(locked, 50_0000_0000);

        let send_amount = 100_0000_0000u64;
        let fee = 300_000u64;
        let (selected, gathered) = state
            .get_multi_spendable_utxos(&watched, eval_height, send_amount + fee, 1, &empty_spent)
            .unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].1.output.value, 80_0000_0000);
        assert_eq!(gathered, 110_0000_0000);

        let mut inputs = Vec::new();
        let mut signing_indices = Vec::new();
        for (op, rec) in &selected {
            inputs.push(TxIn { previous_output_hash: op.tx_hash, vout: op.vout });
            signing_indices.push(*hash_to_idx.get(&rec.output.public_key_hash).unwrap());
        }

        let outputs = vec![
            TxOut { value: send_amount, public_key_hash: [0x99u8; 32], recovery: None },
            TxOut { value: gathered - send_amount - fee, public_key_hash: e0.pubkey_hash, recovery: None },
        ];

        let mut tx = Transaction { inputs, outputs, witnesses: vec![] };
        let core_id = tx.calculate_id();
        tx.witnesses = wallet.sign_inputs_parallel(&core_id, &signing_indices).unwrap();

        assert_eq!(state.validate_transaction(&tx, eval_height, false), Ok(fee));
    }
}

#[cfg(test)]
mod unique_outputs_tests {
    use super::*;
    use crate::consensus::MAX_TARGET;
    use crate::transaction::{TxIn, TxOut, TxWitness};
    use std::collections::BTreeMap;

    const REWARD: u64 = 50_0000_0000;
    const MINER: [u8; 32] = [5u8; 32];

    /// A coinbase paying the full reward to `to`, with `vout` in its input.
    fn coinbase(vout: u32, to: [u8; 32]) -> Transaction {
        Transaction {
            inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout }],
            outputs: vec![TxOut { value: REWARD, public_key_hash: to, recovery: None }],
            witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
        }
    }

    fn block(txs: Vec<Transaction>) -> Block {
        Block::new([1u8; 32], txs, MAX_TARGET, 0)
    }

    fn first_output(tx: &Transaction) -> OutPoint {
        OutPoint { tx_hash: tx.calculate_id(), vout: 0 }
    }

    fn snapshot(state: &UtxoState) -> BTreeMap<([u8; 32], u32), (u64, [u8; 32], u64, bool)> {
        state
            .unspent_outputs
            .iter()
            .map(|(op, r)| ((op.tx_hash, op.vout), (r.output.value, r.output.public_key_hash, r.height, r.is_coinbase)))
            .collect()
    }

    /// A ledger holding one coinbase output mined at height 1000.
    fn mined_at_1000() -> (UtxoState, Transaction) {
        let mut state = UtxoState::new();
        let original = coinbase(1_000, MINER);
        state.process_block_with(&block(vec![original.clone()]), 1_000, false, true).unwrap();
        (state, original)
    }

    fn assert_refused(state: &mut UtxoState, b: &Block, height: u64, reason: &str) {
        let before = snapshot(state);
        let err = state.process_block_with(b, height, false, true).err().expect("the block should be refused");
        assert!(err.contains(reason), "expected `{reason}`, got: {err}");
        assert_eq!(snapshot(state), before, "a refused block must not change the UTXO set");
    }

    // Below the activation height the old behaviour is kept, and this is what
    // it allows: a later block repeats an earlier coinbase, the record is
    // replaced, and disconnecting that block deletes the output for good.
    #[test]
    fn without_the_rules_a_repeated_coinbase_destroys_the_original_on_reorg() {
        let mut state = UtxoState::new();
        let original = coinbase(1_000, MINER);
        state.process_block_with(&block(vec![original.clone()]), 1_000, false, false).unwrap();
        let op = first_output(&original);
        let before = snapshot(&state);

        let repeat = coinbase(1_000, MINER);
        assert_eq!(repeat.calculate_id(), original.calculate_id());
        let undo = state.process_block_with(&block(vec![repeat]), 1_500, false, false).unwrap();
        assert_eq!(state.unspent_outputs[&op].height, 1_500);
        assert_eq!(state.unspent_outputs.len(), 1);
        assert!(undo.spent_utxos.is_empty());

        state.disconnect_block(&undo).unwrap();
        assert!(!state.unspent_outputs.contains_key(&op));
        assert_ne!(snapshot(&state), before);
    }

    #[test]
    fn a_coinbase_repeated_at_a_later_height_is_refused() {
        let (mut state, original) = mined_at_1000();
        let repeat = block(vec![coinbase(1_000, MINER)]);
        assert_refused(&mut state, &repeat, 1_500, "does not carry the block height");
        assert_eq!(state.unspent_outputs[&first_output(&original)].height, 1_000);
    }

    #[test]
    fn a_coinbase_must_carry_its_own_height() {
        let (mut state, _) = mined_at_1000();
        for wrong in [0u32, 1_000, 1_499, 1_501, u32::MAX] {
            let b = block(vec![coinbase(wrong, [6u8; 32])]);
            assert_refused(&mut state, &b, 1_500, "does not carry the block height");
        }
        let honest = block(vec![coinbase(1_500, [6u8; 32])]);
        assert!(state.process_block_with(&honest, 1_500, false, true).is_ok());
    }

    #[test]
    fn an_output_that_already_exists_cannot_be_created_again() {
        // The coinbase is well formed for its height, but its output is
        // already in the UTXO set.
        let mut state = UtxoState::new();
        let cb = coinbase(1_500, MINER);
        let op = first_output(&cb);
        state.unspent_outputs.insert(op.clone(), UtxoRecord {
            output: TxOut { value: REWARD, public_key_hash: MINER, recovery: None },
            height: 900,
            is_coinbase: true,
        });
        assert_refused(&mut state, &block(vec![cb.clone()]), 1_500, "would overwrite an existing unspent output");
        assert_eq!(state.unspent_outputs[&op].height, 900);

        // Once the earlier output is gone the same block is fine.
        state.unspent_outputs.remove(&op);
        assert!(state.process_block_with(&block(vec![cb]), 1_500, false, true).is_ok());
    }

    #[test]
    fn the_same_miner_and_reward_give_a_new_txid_at_every_height() {
        let mut state = UtxoState::new();
        let mut undo = Vec::new();
        for height in 1_000..1_003u64 {
            let b = block(vec![coinbase(height as u32, MINER)]);
            undo.push(state.process_block_with(&b, height, false, true).unwrap());
        }
        assert_eq!(state.unspent_outputs.len(), 3);

        // Disconnecting the tip removes its own coinbase and nothing else.
        state.disconnect_block(&undo.pop().unwrap()).unwrap();
        assert_eq!(state.unspent_outputs.len(), 2);
        assert!(state.unspent_outputs.contains_key(&first_output(&coinbase(1_000, MINER))));
        assert!(state.unspent_outputs.contains_key(&first_output(&coinbase(1_001, MINER))));
    }

    #[test]
    fn the_genesis_coinbase_is_exempt() {
        let genesis = Block::genesis();
        assert_ne!(genesis.transactions[0].inputs[0].vout, 0);
        assert!(UtxoState::new().process_block_with(&genesis, 0, true, true).is_ok());
    }

    #[test]
    fn process_block_applies_the_rules_from_the_configured_height() {
        // Still inside the first reward era, so the full reward is valid here.
        let height = 200_000u64;
        let active = height >= crate::config::UNIQUE_OUTPUTS_HEIGHT;
        let wrong_height = block(vec![coinbase(7, MINER)]);
        assert_eq!(UtxoState::new().process_block(&wrong_height, height, false).is_err(), active);

        let honest = block(vec![coinbase(height as u32, MINER)]);
        assert!(UtxoState::new().process_block(&honest, height, false).is_ok());
    }
}
