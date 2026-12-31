// src/consensus/mod.rs
pub mod asert;

use crate::block::Block;
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Sha256, Digest};
use std::sync::atomic::{AtomicU64, Ordering};

// Max future time allowance (1 hour)
pub const MAX_FUTURE_TIME_SECS: u64 = 3600; 

// Absolute network target ceiling.
// Preserved for backward compatibility with historical consensus (Block 1938).
// Dynamic runtime difficulty is strictly bounded by the ASERT engine.
pub const MAX_TARGET: u64 = 0x0000_00FF_FFFF_FFFF;

static LAST_PRINTED_HEIGHT: AtomicU64 = AtomicU64::new(0);

pub struct ConsensusEngine;

impl ConsensusEngine {
    /// ASERTi3-2d (Per-Block) Target Calculation
    pub fn calculate_next_target(
        anchor_timestamp: u64,
        anchor_target: u64,
        latest_block_timestamp: u64,
        chain_length: u64, 
    ) -> u64 {
        if chain_length <= 1 {
            return anchor_target; 
        }

        // CORE-V2: Historical consensus override for Block 1938.
        if chain_length == 1938 {
            return 0x0000_00FF_FFFF_FFFF;
        }

        let mut height_diff = chain_length.saturating_sub(0); 
        // CORE-V2: Offset attacker's block inflation to stabilize ASERT curve.
        if chain_length > 1938 {
            height_diff = chain_length.saturating_sub(1700);
        }

        let final_target = asert::calculate_asert_target(
            anchor_target,
            anchor_timestamp,
            latest_block_timestamp,
            height_diff,
            chain_length >= crate::config::ASERT_CUBIC_FIX_HEIGHT,
        );

        // Log target only once per block height
        let last_printed = LAST_PRINTED_HEIGHT.load(Ordering::Relaxed);
        if chain_length != last_printed {
            println!("[INFO] Block {}: Target 0x{:016x}", chain_length, final_target);
            LAST_PRINTED_HEIGHT.store(chain_length, Ordering::Relaxed);
        }

        final_target
    }

    /// Enforces MTP-11 (Median Time Past) and strict future time clamping.
    /// Prevents time-warp attacks and ensures monotonic block progression.
    pub fn verify_timestamp(incoming_block: &Block, past_timestamps: &[u64]) -> Result<(), &'static str> {
        let incoming_time = incoming_block.header.timestamp;
        let current_local_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Strict Future Time Clamp
        if incoming_time > current_local_time + MAX_FUTURE_TIME_SECS {
            return Err("Security: Block timestamp exceeds maximum future threshold.");
        }

        // 2. MTP-11 (Median Time Past) calculation
        let mtp = if past_timestamps.is_empty() {
            0 // Genesis fallback: Allows the very first blocks to pass safely
        } else {
            let len = past_timestamps.len();
            let effective_len = std::cmp::min(len, 11);
            
            // Zero-trust tail extraction ensures only the latest blocks are validated
            let tail_slice = &past_timestamps[len - effective_len..];

            // Zero-cost CPU stack allocation
            let mut temp_stack = [0u64; 11];
            let valid_slice = &mut temp_stack[..effective_len];
            
            valid_slice.copy_from_slice(tail_slice);

            // O(N) selection for median extraction without sorting overhead
            let mid_index = effective_len / 2;
            let (_, &mut median, _) = valid_slice.select_nth_unstable(mid_index);
            
            median
        };

        // Absolute Monotonic Enforcement
        if incoming_time <= mtp {
            return Err("Security: Block timestamp MUST be strictly greater than MTP-11 (Median Time Past).");
        }

        Ok(())
    }


    pub fn required_target(
        anchor_timestamp: u64,
        anchor_target: u64,
        parent_timestamp: u64,
        height: u64,
    ) -> u64 {
        Self::calculate_next_target(anchor_timestamp, anchor_target, parent_timestamp, height)
            .min(MAX_TARGET)
    }

    pub fn verify_block_target_and_pow(
        block: &Block,
        required: u64,
    ) -> Result<(), &'static str> {
        if block.header.target > MAX_TARGET {
            return Err("Consensus Violation: target above network maximum.");
        }
        if block.header.target != required {
            return Err("Consensus Violation: declared target does not match the required target.");
        }
        if !Self::verify_proof_of_work(block, required) {
            return Err("Consensus Violation: insufficient proof-of-work.");
        }
        Ok(())
    }

    /// Everything that can be checked about a block from its parent alone,
    /// before the UTXO set comes into it. `past_timestamps` are those of up to
    /// eleven ancestors.
    pub fn verify_before_connect(
        block: &Block,
        height: u64,
        required: u64,
        past_timestamps: &[u64],
    ) -> Result<(), &'static str> {
        verify_checkpoint(height, &block.calculate_hash())?;
        if height >= crate::config::CONSENSUS_HARDFORK_V2_HEIGHT {
            Self::verify_block_target_and_pow(block, required)?;
        } else if !Self::verify_proof_of_work(block, block.header.target) {
            return Err("Consensus Violation: insufficient proof-of-work (legacy).");
        }
        if block.get_physical_size() > crate::config::MAX_BLOCK_SIZE_BYTES
            || block.get_block_weight() > crate::config::MAX_BLOCK_WEIGHT as u64
            || block.get_block_sigops() > crate::config::MAX_BLOCK_SIGOPS as usize
        {
            return Err("Consensus Violation: block exceeds size, weight or sigops limits.");
        }
        if !Self::verify_merkle_root(block) {
            return Err("Consensus Violation: merkle root mismatch.");
        }
        if height >= crate::config::WITNESS_COMMITMENT_ACTIVATION_HEIGHT
            && !Self::verify_witness_commitment(block)
        {
            return Err("Consensus Violation: witness commitment mismatch.");
        }
        Self::verify_timestamp(block, past_timestamps)
    }

    /// Verifies the Proof-of-Work hash against the current target.
    pub fn verify_proof_of_work(block: &Block, target: u64) -> bool {
        let hash = block.calculate_hash();
        let mut prefix_bytes = [0u8; 8];
        prefix_bytes.copy_from_slice(&hash[0..8]);
        let hash_prefix = u64::from_be_bytes(prefix_bytes);
        
        hash_prefix <= target
    }

    /// Validates transaction integrity with O(N) time and minimal memory footprint.
    /// Checks commit_merkle_root against the block's witness hashes, binding
    /// the signatures to the block hash the same way merkle_root binds the txs.
    pub fn verify_witness_commitment(block: &Block) -> bool {
        let witness_hashes: Vec<[u8; 32]> = block.transactions.iter()
            .map(|tx| tx.calculate_witness_hash())
            .collect();
        crate::crypto::merkle::build_merkle_root(witness_hashes) == block.header.commit_merkle_root
    }

    pub fn verify_merkle_root(block: &Block) -> bool {
        if block.transactions.is_empty() { return false; }

        let mut current_level: Vec<[u8; 32]> = block.transactions.iter()
            .map(|tx| tx.calculate_id())
            .collect();

        // CVE-2012-2459: duplicated txids can produce the same root as a
        // different transaction list, so they are never valid.
        if crate::crypto::merkle::has_duplicate_txs(&current_level) {
            return false;
        }

        while current_level.len() > 1 {
            if current_level.len() % 2 != 0 {
                current_level.push(current_level.last().unwrap().clone());
            }
            let mut next_level = Vec::with_capacity(current_level.len() / 2);
            for chunk in current_level.chunks(2) {
                let mut hasher = Sha256::new();
                hasher.update(&chunk[0]);
                hasher.update(&chunk[1]);
                next_level.push(hasher.finalize().into());
            }
            current_level = next_level;
        }

        current_level[0] == block.header.merkle_root
    }
}

use std::collections::HashMap;
use lazy_static::lazy_static;

lazy_static! {
    // MAINNET CHECKPOINTS
    // Immutable trust anchors mapped by absolute block height.
    pub static ref CHECKPOINTS: HashMap<u64, [u8; 32]> = {
        let mut m = HashMap::new();
        
        // Block 0: Genesis.
        m.insert(0, parse_hex("00000039ed259365a978de048e4c3d22a75e07573035e00ef4d0f1ea1b934402"));
        
        // Block 100：First hardcoded stability checkpoint.
        m.insert(100, parse_hex("00000000f7848b67987d7b4dcbc5dfc541cc98ef7ec108eb3380154df294c330"));

        // Block 200: Second hardcoded stability checkpoint (Mainnet Launch Anchor).
        m.insert(200, parse_hex("00000000e78797980fc697b63da596ac20d14528c2b001ad794688f3ad3b062d"));
        
        // CORE-V2: Immutable trust anchor for post-rescue chain structure.
        // Local rescue executed successfully. Hash sealed.
        m.insert(1938, parse_hex("0000006873ebe098064205450bb0453a600d98b8f31966dd5f226ac658a2b425"));

        // CORE-V3: Consensus checkpoint for post-inflation state stabilization.
        m.insert(3620, parse_hex("000000004cad8998d3f507e98f264ee8b2f5aa211cddf869eca0b50201e87c77"));

        // =================================================================
        // GENESIS LOCK: THE 10000 BLOCK MILESTONE
        // =================================================================
        m.insert(10000, parse_hex("000000000089f7e3ca2260477c830545abd6e02fc514703e39f2c25fd30486d4"));

        // Immutable trust anchor following PR #8 validation hardening.
        m.insert(22800, parse_hex("00000000008d248f87a702956598d8211500fffb7da871053b40dbf8c78856ca"));
        
        // Witness commitment activation anchor & 30K Milestone checkpoint.
        m.insert(25000, parse_hex("000000000020eaed04bccbac8f187ce8658636192992c0a3ba4ccc05e5dce2a6"));
        m.insert(30000, parse_hex("0000000000013919c44c62cfde9731b8bed325eb5cceb9e5c663a10797e4a7ba"));

        m
    };
}

// Converts hex string to raw bytes once during node initialization.
// Prevents dynamic memory allocation in the consensus hot loop.
fn parse_hex(hex: &str) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    bytes
}

/// Whether a block at `height` that is not ours has been ruled out by a
/// checkpoint. Once our chain has passed a checkpoint, a chain that leaves it at
/// or below that height would have another block where the checkpoint is, so
/// nothing on it can ever be connected. `chain` is our chain, genesis first.
pub fn behind_passed_checkpoint(height: u64, block_hash: &[u8; 32], chain: &[[u8; 32]]) -> bool {
    let tip = chain.len().saturating_sub(1) as u64;
    let passed = CHECKPOINTS.keys().copied().filter(|h| *h <= tip).max().unwrap_or(0);
    height <= passed && chain.get(height as usize) != Some(block_hash)
}

// Validates block hash against hardcoded physical checkpoints via O(1) memory lookup.
pub fn verify_checkpoint(height: u64, block_hash: &[u8; 32]) -> Result<(), &'static str> {
    if let Some(expected_hash) = CHECKPOINTS.get(&height) {
        if block_hash != expected_hash {
            println!("[ERROR] Consensus: Checkpoint mismatch at height {}.", height);
            return Err("Checkpoint violation: Hardcoded hash mismatch.");
        }
    }
    Ok(())
}



#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::transaction::{Transaction, TxIn, TxOut, TxWitness};

    fn tx(seed: u8) -> Transaction {
        Transaction {
            inputs: vec![TxIn { previous_output_hash: [seed; 32], vout: 0 }],
            outputs: vec![TxOut { value: 1, public_key_hash: [seed; 32], recovery: None }],
            witnesses: vec![TxWitness { signature: vec![seed; 8], public_key: vec![seed; 8] }],
        }
    }

    #[test]
    fn duplicate_txids_never_pass_merkle_check() {
        let (a, b, c) = (tx(1), tx(2), tx(3));
        let good = Block::new([0u8; 32], vec![a.clone(), b.clone(), c.clone()], 1, 0);
        assert!(ConsensusEngine::verify_merkle_root(&good));
        // [a, b, c, c] hashes to the same root as [a, b, c] (odd leaf duplication).
        let mut dup = good.clone();
        dup.transactions = vec![a, b, c.clone(), c];
        assert_eq!(crate::crypto::merkle::build_merkle_root(dup.transactions.iter().map(|t| t.calculate_id()).collect()), good.header.merkle_root);
        assert!(!ConsensusEngine::verify_merkle_root(&dup));
    }

    #[test]
    fn a_connecting_block_is_checked_in_full() {
        const HEIGHT: u64 = 40_000;
        let check = |b: &Block, required| ConsensusEngine::verify_before_connect(b, HEIGHT, required, &[5, 6, 7]);
        // Any hash meets this target, so the target is all there is to compare.
        let mined = |mut b: Block| {
            while !ConsensusEngine::verify_proof_of_work(&b, b.header.target) {
                b.header.nonce += 1;
            }
            b
        };
        // Easy enough to mine here would be above the ceiling, which has to be
        // refused before anything else is looked at.
        let easy = mined(Block::new([0u8; 32], vec![tx(1)], u64::MAX, 0));
        assert!(check(&easy, u64::MAX).unwrap_err().contains("above network maximum"));
        let good = mined(Block::new([0u8; 32], vec![tx(1), tx(2)], MAX_TARGET, 0));
        assert_eq!(check(&good, MAX_TARGET), Ok(()));
        assert!(check(&good, MAX_TARGET - 1).unwrap_err().contains("required target"));
        let mut bad = good.clone();
        bad.transactions.pop();
        assert!(check(&bad, MAX_TARGET).unwrap_err().contains("merkle"));
        let mut bad = good.clone();
        bad.transactions[1].witnesses[0].signature = vec![9; 8];
        assert!(check(&bad, MAX_TARGET).unwrap_err().contains("witness commitment"));
        let late = [good.header.timestamp; 3];
        assert!(ConsensusEngine::verify_before_connect(&good, HEIGHT, MAX_TARGET, &late).unwrap_err().contains("MTP"));
    }

    /// The target a block has to name is the curve from the genesis anchor, with
    /// two pieces of history built in: block 1938 took the easiest target, and
    /// from then on the curve counts 1700 blocks fewer. A change to either would
    /// turn away the chain that exists.
    #[test]
    fn the_required_target_keeps_the_history_of_the_chain() {
        let (anchor_time, anchor_target) = (1_700_000_000u64, 0x0000_0000_00FF_FFFFu64);
        // Two hours behind schedule, so that the curve has moved off the anchor.
        let late = |height: u64| anchor_time + 600 * height + 7200;
        let curve = |counted: u64, time: u64| asert::calculate_asert_target(anchor_target, anchor_time, time, counted, false);
        let target = |height: u64, time: u64| ConsensusEngine::calculate_next_target(anchor_time, anchor_target, time, height);

        // The first block takes the target of the anchor, whatever its time.
        assert_eq!(target(0, late(0)), anchor_target);
        assert_eq!(target(1, late(1)), anchor_target);
        // Up to the exception every block counts.
        for height in [2, 100, 1937] {
            assert_eq!(target(height, late(height)), curve(height, late(height)), "height {height}");
            assert_ne!(target(height, late(height)), anchor_target, "height {height}");
            assert_ne!(target(height, late(height)), curve(height - 1, late(height)), "height {height}");
        }
        // The exception itself.
        assert_eq!(target(1938, late(1938)), 0x0000_00FF_FFFF_FFFF);
        assert_eq!(target(1938, anchor_time), 0x0000_00FF_FFFF_FFFF);
        // After it, 1700 blocks fewer.
        for height in [1939, 21_500, 40_000] {
            let time = anchor_time + 600 * (height - 1700) + 7200;
            assert_eq!(target(height, time), curve(height - 1700, time), "height {height}");
            assert_ne!(target(height, time), curve(height - 1699, time), "height {height}");
            assert_ne!(target(height, time), 0x0000_00FF_FFFF_FFFF, "height {height}");
        }

        // What a block is held to is the same number. The curve stops at its own
        // ceiling, and the exception is the easiest target there is.
        let required = |height: u64, time: u64| ConsensusEngine::required_target(anchor_time, anchor_target, time, height);
        assert_eq!(required(100, late(100)), target(100, late(100)));
        let month_late = late(100) + 30 * 86_400;
        assert_eq!(required(100, month_late), 0x0000_0000_FFFF_FFFF);
        assert_eq!(required(1938, late(1938)), MAX_TARGET);
    }

    /// The three limits on a block, each on its own: over it the block is
    /// refused, exactly at it the block goes on to the checks that follow.
    #[test]
    fn a_block_over_a_limit_is_refused_and_one_at_it_is_not() {
        use crate::config::{MAX_BLOCK_SIGOPS, MAX_BLOCK_SIZE_BYTES, MAX_BLOCK_WEIGHT};
        // Below the fork height a block names its own target, so nothing has to
        // be mined here.
        const HEIGHT: u64 = 5;
        let check = |b: &Block| ConsensusEngine::verify_before_connect(b, HEIGHT, 0, &[5, 6, 7]);
        let over = |b: &Block| check(b).is_err_and(|e| e.contains("size, weight or sigops"));
        let block = |inputs: usize, outputs: usize, signature: usize| {
            let t = Transaction {
                inputs: (0..inputs).map(|n| TxIn { previous_output_hash: [1; 32], vout: n as u32 }).collect(),
                outputs: (0..outputs).map(|_| TxOut { value: 1, public_key_hash: [2; 32], recovery: None }).collect(),
                witnesses: vec![TxWitness { signature: vec![3; signature], public_key: vec![] }],
            };
            Block::new([0u8; 32], vec![t], u64::MAX, 0)
        };

        // Size. A byte of signature adds one to the size and little to the weight.
        let room = MAX_BLOCK_SIZE_BYTES - block(1, 1, 0).get_physical_size();
        let full = block(1, 1, room);
        assert_eq!(full.get_physical_size(), MAX_BLOCK_SIZE_BYTES);
        assert!(full.get_block_weight() < MAX_BLOCK_WEIGHT as u64 && full.get_block_sigops() < MAX_BLOCK_SIGOPS as usize);
        assert_eq!(check(&full), Ok(()));
        assert!(over(&block(1, 1, room + 1)));

        // Weight. Outputs weigh about four times their size.
        let outputs = 198_000;
        let room = (MAX_BLOCK_WEIGHT as u64 - block(1, outputs, 0).get_block_weight()) as usize;
        let full = block(1, outputs, room);
        assert_eq!(full.get_block_weight(), MAX_BLOCK_WEIGHT as u64);
        assert!(full.get_physical_size() < MAX_BLOCK_SIZE_BYTES && full.get_block_sigops() < MAX_BLOCK_SIGOPS as usize);
        assert_eq!(check(&full), Ok(()));
        assert!(over(&block(1, outputs, room + 1)));

        // Signature checks, one for each input.
        let most = MAX_BLOCK_SIGOPS as usize;
        let full = block(most, 1, 0);
        assert!(full.get_physical_size() < MAX_BLOCK_SIZE_BYTES && full.get_block_weight() < MAX_BLOCK_WEIGHT as u64);
        assert_eq!(check(&full), Ok(()));
        assert!(over(&block(most + 1, 1, 0)));

        // And below the fork height the block still has to meet the target it names.
        let unmined = Block::new([0u8; 32], vec![tx(1)], 0, 0);
        assert!(check(&unmined).unwrap_err().contains("legacy"));
    }

    #[test]
    fn nothing_branches_off_below_a_checkpoint_we_have_passed() {
        let chain: Vec<[u8; 32]> = (0..=250u64).map(|h| { let mut x = [0u8; 32]; x[..8].copy_from_slice(&h.to_be_bytes()); x }).collect();
        let other = [0xEE; 32];
        // 200 is the last checkpoint at or below a tip of 250.
        assert!(behind_passed_checkpoint(1, &other, &chain));
        assert!(behind_passed_checkpoint(200, &other, &chain));
        assert!(!behind_passed_checkpoint(200, &chain[200], &chain));
        assert!(!behind_passed_checkpoint(201, &other, &chain));
        assert!(!behind_passed_checkpoint(251, &other, &chain));
        // A node that is still syncing has passed fewer checkpoints.
        assert!(!behind_passed_checkpoint(150, &other, &chain[..=160]));
        assert!(behind_passed_checkpoint(100, &other, &chain[..=160]));
        assert!(!behind_passed_checkpoint(1, &other, &chain[..=50]));
    }

    #[test]
    fn witness_commitment_binds_signatures() {
        let block = Block::new([0u8; 32], vec![tx(1), tx(2)], 1, 0);
        assert!(ConsensusEngine::verify_witness_commitment(&block));
        let mut tampered = block.clone();
        tampered.transactions[1].witnesses[0].signature = vec![9u8; 8];
        assert!(ConsensusEngine::verify_merkle_root(&tampered), "txids unchanged");
        assert!(!ConsensusEngine::verify_witness_commitment(&tampered));
    }
}
