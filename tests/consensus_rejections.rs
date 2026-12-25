// Consensus rejection tests.
//
// Each test hands the node an invalid block or transaction and checks that it
// is refused for the expected reason. Tests that go through the ledger also
// check that a refused block leaves the UTXO set untouched. Everything is
// driven through the public API, the way the node itself validates a block:
// ConsensusEngine for the header and structure checks, UtxoState for the
// ledger rules.

use std::collections::BTreeMap;

use quantum_btc::block::Block;
use quantum_btc::config::COINBASE_MATURITY;
use quantum_btc::consensus::{verify_checkpoint, ConsensusEngine, MAX_FUTURE_TIME_SECS, MAX_TARGET};
use quantum_btc::crypto::ml_dsa;
use quantum_btc::economics::{CentralBank, HALVING_INTERVAL, INITIAL_REWARD};
use quantum_btc::transaction::{OutPoint, Transaction, TxIn, TxOut, TxWitness};
use quantum_btc::utxo::{UtxoRecord, UtxoState, MAX_MONEY};
use sha2::{Digest, Sha256};

const REWARD: u64 = INITIAL_REWARD;
const HEIGHT: u64 = 1_000;
const FUNDS: u64 = 10_0000_0000;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct Key {
    pk: Vec<u8>,
    sk: Vec<u8>,
}

impl Key {
    fn new(seed: u8) -> Self {
        let (pk, sk) = ml_dsa::generate_deterministic_keypair(&[seed; 32]);
        Key { pk, sk }
    }

    fn pkh(&self) -> [u8; 32] {
        Sha256::digest(&self.pk).into()
    }
}

fn out(value: u64, to: [u8; 32]) -> TxOut {
    TxOut { value, public_key_hash: to, recovery: None }
}

fn coinbase(height: u64, value: u64, to: [u8; 32]) -> Transaction {
    Transaction {
        inputs: vec![TxIn { previous_output_hash: [0u8; 32], vout: height as u32 }],
        outputs: vec![out(value, to)],
        witnesses: vec![TxWitness { signature: vec![], public_key: vec![] }],
    }
}

/// A transaction spending `inputs`, every input signed by `key`.
fn spend(key: &Key, inputs: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    let mut tx = Transaction {
        inputs: inputs
            .iter()
            .map(|op| TxIn { previous_output_hash: op.tx_hash, vout: op.vout })
            .collect(),
        outputs,
        witnesses: vec![],
    };
    let sig = ml_dsa::sign_message(&tx.calculate_id(), &key.sk);
    tx.witnesses = inputs
        .iter()
        .map(|_| TxWitness { signature: sig.clone(), public_key: key.pk.clone() })
        .collect();
    tx
}

fn outpoint(tx: &Transaction, vout: u32) -> OutPoint {
    OutPoint { tx_hash: tx.calculate_id(), vout }
}

/// A ledger holding one mature output of FUNDS owned by `key`.
fn funded(key: &Key) -> (UtxoState, OutPoint) {
    let mut state = UtxoState::new();
    let op = OutPoint { tx_hash: [7u8; 32], vout: 0 };
    state.unspent_outputs.insert(
        op.clone(),
        UtxoRecord { output: out(FUNDS, key.pkh()), height: 1, is_coinbase: false },
    );
    (state, op)
}

fn block(txs: Vec<Transaction>) -> Block {
    Block::new([1u8; 32], txs, MAX_TARGET, 0)
}

/// A block holding a coinbase and one honest spend.
fn two_tx_block() -> Block {
    let key = Key::new(1);
    let (_, op) = funded(&key);
    let tx = spend(&key, &[op], vec![out(FUNDS - 5_000, [2u8; 32])]);
    block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx])
}

/// A comparable view of the UTXO set.
fn snapshot(state: &UtxoState) -> BTreeMap<([u8; 32], u32), (u64, [u8; 32], u64, bool)> {
    state
        .unspent_outputs
        .iter()
        .map(|(op, r)| {
            ((op.tx_hash, op.vout), (r.output.value, r.output.public_key_hash, r.height, r.is_coinbase))
        })
        .collect()
}

/// Applies `b` and checks that it is refused for `reason` without touching the ledger.
fn assert_block_refused(state: &mut UtxoState, b: &Block, height: u64, reason: &str) {
    let before = snapshot(state);
    let err = state.process_block(b, height, false).err().expect("the block should be refused");
    assert!(err.contains(reason), "expected `{reason}`, got: {err}");
    assert_eq!(snapshot(state), before, "a refused block must not change the UTXO set");
}

/// Checks that `tx` is refused for `reason` when validated on its own.
fn assert_tx_refused(state: &UtxoState, tx: &Transaction, height: u64, reason: &str) {
    let err = state.validate_transaction(tx, height, false).unwrap_err();
    assert!(err.contains(reason), "expected `{reason}`, got: {err}");
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// A block with the given header timestamp.
fn at(timestamp: u64) -> Block {
    let mut b = two_tx_block();
    b.header.timestamp = timestamp;
    b
}

// ---------------------------------------------------------------------------
// Block structure: merkle root and witness commitment
// ---------------------------------------------------------------------------

#[test]
fn an_honest_block_passes_the_structure_checks() {
    let b = two_tx_block();
    assert!(ConsensusEngine::verify_merkle_root(&b));
    assert!(ConsensusEngine::verify_witness_commitment(&b));
}

#[test]
fn a_wrong_merkle_root_is_refused() {
    let mut b = two_tx_block();
    b.header.merkle_root[0] ^= 1;
    assert!(!ConsensusEngine::verify_merkle_root(&b));
}

#[test]
fn a_wrong_witness_commitment_is_refused() {
    let mut b = two_tx_block();
    b.header.commit_merkle_root[0] ^= 1;
    assert!(!ConsensusEngine::verify_witness_commitment(&b));
}

#[test]
fn reordered_transactions_are_refused() {
    let mut b = two_tx_block();
    b.transactions.swap(0, 1);
    assert!(!ConsensusEngine::verify_merkle_root(&b));
    assert!(!ConsensusEngine::verify_witness_commitment(&b));
}

#[test]
fn an_added_or_dropped_transaction_is_refused() {
    let mut dropped = two_tx_block();
    dropped.transactions.pop();
    assert!(!ConsensusEngine::verify_merkle_root(&dropped));
    assert!(!ConsensusEngine::verify_witness_commitment(&dropped));

    let mut added = two_tx_block();
    added.transactions.push(coinbase(HEIGHT + 1, 1, [3u8; 32]));
    assert!(!ConsensusEngine::verify_merkle_root(&added));
    assert!(!ConsensusEngine::verify_witness_commitment(&added));
}

#[test]
fn a_block_without_transactions_is_refused() {
    let mut b = two_tx_block();
    b.transactions.clear();
    assert!(!ConsensusEngine::verify_merkle_root(&b));
    assert_block_refused(&mut UtxoState::new(), &b, HEIGHT, "no transactions");
}

// ---------------------------------------------------------------------------
// Header: target, proof of work, timestamps, checkpoints
// ---------------------------------------------------------------------------

// The genesis block is the one block in the source tree that carries real
// proof of work, so the target and work checks start from it.

#[test]
fn the_genesis_block_meets_its_target() {
    let genesis = Block::genesis();
    assert_eq!(genesis.header.target, MAX_TARGET);
    assert_eq!(ConsensusEngine::verify_block_target_and_pow(&genesis, MAX_TARGET), Ok(()));
}

#[test]
fn a_target_above_the_network_maximum_is_refused() {
    let mut b = Block::genesis();
    b.header.target = MAX_TARGET + 1;
    let err = ConsensusEngine::verify_block_target_and_pow(&b, MAX_TARGET + 1).unwrap_err();
    assert!(err.contains("above network maximum"), "got: {err}");
}

#[test]
fn a_target_other_than_the_required_one_is_refused() {
    // The work in the genesis block would satisfy this slightly harder
    // target too, so only the declared target is at fault.
    let genesis = Block::genesis();
    let required = MAX_TARGET - 1;
    assert!(ConsensusEngine::verify_proof_of_work(&genesis, required));
    let err = ConsensusEngine::verify_block_target_and_pow(&genesis, required).unwrap_err();
    assert!(err.contains("does not match the required target"), "got: {err}");
}

#[test]
fn insufficient_work_is_refused() {
    let mut b = Block::genesis();
    b.header.nonce += 1;
    let err = ConsensusEngine::verify_block_target_and_pow(&b, MAX_TARGET).unwrap_err();
    assert!(err.contains("insufficient proof-of-work"), "got: {err}");
}

#[test]
fn proof_of_work_compares_the_first_eight_hash_bytes_with_the_target() {
    let genesis = Block::genesis();
    let hash = genesis.calculate_hash();
    let prefix = u64::from_be_bytes(hash[..8].try_into().unwrap());
    assert!(prefix > 0);
    assert!(ConsensusEngine::verify_proof_of_work(&genesis, prefix));
    assert!(!ConsensusEngine::verify_proof_of_work(&genesis, prefix - 1));
}

#[test]
fn a_timestamp_too_far_in_the_future_is_refused() {
    let limit = now() + MAX_FUTURE_TIME_SECS;
    let err = ConsensusEngine::verify_timestamp(&at(limit + 600), &[]).unwrap_err();
    assert!(err.contains("future"), "got: {err}");
    assert_eq!(ConsensusEngine::verify_timestamp(&at(limit - 600), &[]), Ok(()));
}

#[test]
fn a_timestamp_at_or_below_the_median_of_the_last_eleven_is_refused() {
    let base = now() - 100_000;
    let past: Vec<u64> = (0..11).map(|i| base + i * 600).collect();
    let median = base + 5 * 600;
    for timestamp in [median - 1, median] {
        let err = ConsensusEngine::verify_timestamp(&at(timestamp), &past).unwrap_err();
        assert!(err.contains("MTP-11"), "got: {err}");
    }
    assert_eq!(ConsensusEngine::verify_timestamp(&at(median + 1), &past), Ok(()));
}

#[test]
fn the_median_does_not_depend_on_the_order_of_the_timestamps() {
    // The node collects the timestamps newest first, walking back from the parent.
    let base = now() - 100_000;
    let past: Vec<u64> = (0..11).rev().map(|i| base + i * 600).collect();
    let median = base + 5 * 600;
    assert!(ConsensusEngine::verify_timestamp(&at(median), &past).is_err());
    assert_eq!(ConsensusEngine::verify_timestamp(&at(median + 1), &past), Ok(()));
}

#[test]
fn a_short_chain_uses_the_median_of_the_blocks_it_has() {
    let base = now() - 100_000;

    let three = [base + 1_200, base, base + 600];
    assert!(ConsensusEngine::verify_timestamp(&at(base + 600), &three).is_err());
    assert_eq!(ConsensusEngine::verify_timestamp(&at(base + 601), &three), Ok(()));

    // With an even count the later of the two middle values is the median.
    let two = [base + 600, base];
    assert!(ConsensusEngine::verify_timestamp(&at(base + 600), &two).is_err());
    assert_eq!(ConsensusEngine::verify_timestamp(&at(base + 601), &two), Ok(()));
}

#[test]
fn the_genesis_block_matches_its_checkpoint() {
    let genesis = Block::genesis();
    assert_eq!(verify_checkpoint(0, &genesis.calculate_hash()), Ok(()));
    assert!(ConsensusEngine::verify_merkle_root(&genesis));
    assert!(ConsensusEngine::verify_witness_commitment(&genesis));
}

#[test]
fn a_block_that_contradicts_a_checkpoint_is_refused() {
    let mut forged = Block::genesis();
    forged.header.nonce += 1;
    let err = verify_checkpoint(0, &forged.calculate_hash()).unwrap_err();
    assert!(err.contains("Checkpoint"), "got: {err}");
    assert!(verify_checkpoint(100, &[0u8; 32]).is_err());
    // Heights without a checkpoint are not constrained.
    assert_eq!(verify_checkpoint(101, &[0u8; 32]), Ok(()));
}

// ---------------------------------------------------------------------------
// Emission schedule
// ---------------------------------------------------------------------------

#[test]
fn the_reward_halves_on_schedule() {
    assert_eq!(CentralBank::get_block_reward(0), 50_0000_0000);
    assert_eq!(CentralBank::get_block_reward(HALVING_INTERVAL - 1), 50_0000_0000);
    assert_eq!(CentralBank::get_block_reward(HALVING_INTERVAL), 25_0000_0000);
    assert_eq!(CentralBank::get_block_reward(2 * HALVING_INTERVAL), 12_5000_0000);
    assert_eq!(CentralBank::get_block_reward(64 * HALVING_INTERVAL), 0);
    assert_eq!(CentralBank::get_block_reward(u64::MAX), 0);
}

#[test]
fn total_emission_stays_under_the_supply_cap() {
    let total: u64 = (0..64)
        .map(|era| CentralBank::get_block_reward(era * HALVING_INTERVAL) * HALVING_INTERVAL)
        .sum();
    assert!(total <= CentralBank::max_supply());
    assert_eq!(CentralBank::max_supply(), MAX_MONEY);
}

// ---------------------------------------------------------------------------
// Coinbase rules
// ---------------------------------------------------------------------------

#[test]
fn a_block_must_start_with_a_coinbase() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let tx = spend(&key, &[op], vec![out(FUNDS - 5_000, [2u8; 32])]);
    assert_block_refused(&mut state, &block(vec![tx]), HEIGHT, "not a valid coinbase");
}

#[test]
fn a_second_coinbase_is_refused() {
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), coinbase(HEIGHT + 1, 1, [8u8; 32])]);
    assert_block_refused(&mut UtxoState::new(), &b, HEIGHT, "Coinbase transaction detected");
}

#[test]
fn the_coinbase_may_claim_reward_plus_fees_and_no_more() {
    let key = Key::new(1);
    let (state, op) = funded(&key);
    let fee = 5_000;
    let tx = spend(&key, &[op], vec![out(FUNDS - fee, [2u8; 32])]);

    let greedy = block(vec![coinbase(HEIGHT, REWARD + fee + 1, [9u8; 32]), tx.clone()]);
    assert_block_refused(&mut state.clone(), &greedy, HEIGHT, "exceeds block reward");

    let exact = block(vec![coinbase(HEIGHT, REWARD + fee, [9u8; 32]), tx]);
    assert!(state.clone().process_block(&exact, HEIGHT, false).is_ok());
}

#[test]
fn the_coinbase_reward_follows_the_height() {
    let stale = block(vec![coinbase(HALVING_INTERVAL, REWARD, [9u8; 32])]);
    assert_block_refused(&mut UtxoState::new(), &stale, HALVING_INTERVAL, "exceeds block reward");

    let halved = block(vec![coinbase(HALVING_INTERVAL, REWARD / 2, [9u8; 32])]);
    assert!(UtxoState::new().process_block(&halved, HALVING_INTERVAL, false).is_ok());
}

#[test]
fn a_coinbase_above_the_money_supply_is_refused() {
    let b = block(vec![coinbase(HEIGHT, MAX_MONEY + 1, [9u8; 32])]);
    assert_block_refused(&mut UtxoState::new(), &b, HEIGHT, "out of range");
}

#[test]
fn coinbase_outputs_cannot_be_spent_before_maturity() {
    let key = Key::new(1);
    let mut state = UtxoState::new();
    let cb = coinbase(HEIGHT, REWARD, key.pkh());
    state.process_block(&block(vec![cb.clone()]), HEIGHT, false).unwrap();

    let tx = spend(&key, &[outpoint(&cb, 0)], vec![out(REWARD - 1_000, [2u8; 32])]);
    let early = HEIGHT + COINBASE_MATURITY - 1;
    let ready = HEIGHT + COINBASE_MATURITY;

    assert_tx_refused(&state, &tx, early, "immature coinbase");
    let too_soon = block(vec![coinbase(early, REWARD, [9u8; 32]), tx.clone()]);
    assert_block_refused(&mut state, &too_soon, early, "immature coinbase");

    assert_eq!(state.validate_transaction(&tx, ready, false), Ok(1_000));
    let on_time = block(vec![coinbase(ready, REWARD, [9u8; 32]), tx]);
    assert!(state.process_block(&on_time, ready, false).is_ok());
}

// ---------------------------------------------------------------------------
// Spending rules
// ---------------------------------------------------------------------------

#[test]
fn an_honest_spend_is_accepted_and_applied() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let fee = 5_000;
    let tx = spend(&key, &[op.clone()], vec![out(FUNDS - fee, [2u8; 32])]);
    assert_eq!(state.validate_transaction(&tx, HEIGHT, false), Ok(fee));

    let cb = coinbase(HEIGHT, REWARD + fee, [9u8; 32]);
    state.process_block(&block(vec![cb.clone(), tx.clone()]), HEIGHT, false).unwrap();

    assert!(!state.unspent_outputs.contains_key(&op));
    assert_eq!(state.unspent_outputs[&outpoint(&tx, 0)].output.value, FUNDS - fee);
    let minted = &state.unspent_outputs[&outpoint(&cb, 0)];
    assert!(minted.is_coinbase);
    assert_eq!(minted.height, HEIGHT);
    assert_eq!(state.unspent_outputs.len(), 2);
}

#[test]
fn spending_a_missing_output_is_refused() {
    let key = Key::new(1);
    let (mut state, _) = funded(&key);
    let ghost = OutPoint { tx_hash: [0xAB; 32], vout: 0 };
    let tx = spend(&key, &[ghost], vec![out(1, [2u8; 32])]);
    assert_tx_refused(&state, &tx, HEIGHT, "non-existent UTXO");
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
    assert_block_refused(&mut state, &b, HEIGHT, "non-existent UTXO");
}

#[test]
fn the_same_input_twice_in_one_transaction_is_refused() {
    // Counted twice, the input would cover an output larger than itself.
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let tx = spend(&key, &[op.clone(), op], vec![out(FUNDS + FUNDS / 2, [2u8; 32])]);
    assert_tx_refused(&state, &tx, HEIGHT, "Duplicate inputs");
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
    assert_block_refused(&mut state, &b, HEIGHT, "Double spend");
}

#[test]
fn a_double_spend_across_two_transactions_in_one_block_is_refused() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let first = spend(&key, &[op.clone()], vec![out(FUNDS - 5_000, [2u8; 32])]);
    let second = spend(&key, &[op], vec![out(FUNDS - 6_000, [3u8; 32])]);
    // Each one is valid on its own.
    assert!(state.validate_transaction(&first, HEIGHT, false).is_ok());
    assert!(state.validate_transaction(&second, HEIGHT, false).is_ok());
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), first, second]);
    assert_block_refused(&mut state, &b, HEIGHT, "Double spend");
}

#[test]
fn spending_an_output_created_earlier_in_the_same_block_is_allowed() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let parent = spend(&key, &[op], vec![out(FUNDS - 5_000, key.pkh())]);
    let child = spend(&key, &[outpoint(&parent, 0)], vec![out(FUNDS - 10_000, [2u8; 32])]);
    let b = block(vec![coinbase(HEIGHT, REWARD + 10_000, [9u8; 32]), parent.clone(), child.clone()]);
    state.process_block(&b, HEIGHT, false).unwrap();
    assert!(!state.unspent_outputs.contains_key(&outpoint(&parent, 0)));
    assert!(state.unspent_outputs.contains_key(&outpoint(&child, 0)));
}

#[test]
fn spending_an_output_created_later_in_the_same_block_is_refused() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let parent = spend(&key, &[op], vec![out(FUNDS - 5_000, key.pkh())]);
    let child = spend(&key, &[outpoint(&parent, 0)], vec![out(FUNDS - 10_000, [2u8; 32])]);
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), child, parent]);
    assert_block_refused(&mut state, &b, HEIGHT, "non-existent UTXO");
}

#[test]
fn outputs_above_inputs_are_refused() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let tx = spend(&key, &[op], vec![out(FUNDS + 1, [2u8; 32])]);
    assert_tx_refused(&state, &tx, HEIGHT, "outputs exceed inputs");
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
    assert_block_refused(&mut state, &b, HEIGHT, "outputs exceed inputs");
}

#[test]
fn output_values_that_overflow_are_refused_in_a_block() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let too_large = spend(&key, &[op.clone()], vec![out(MAX_MONEY + 1, [2u8; 32])]);
    // Each output is in range here, but the total is not.
    let total_too_large = spend(&key, &[op.clone()], vec![out(MAX_MONEY, [2u8; 32]), out(1, [3u8; 32])]);
    // Under wrapping arithmetic these two outputs would add up to 1.
    let wrapping = spend(&key, &[op], vec![out(u64::MAX, [2u8; 32]), out(2, [3u8; 32])]);
    for tx in [too_large, total_too_large, wrapping] {
        let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
        assert_block_refused(&mut state, &b, HEIGHT, "out of range");
    }
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[test]
fn a_valid_signature_from_the_wrong_key_is_refused() {
    let owner = Key::new(1);
    let thief = Key::new(2);
    let (mut state, op) = funded(&owner);
    let tx = spend(&thief, &[op], vec![out(FUNDS - 5_000, thief.pkh())]);
    assert_tx_refused(&state, &tx, HEIGHT, "Invalid signature");
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
    assert_block_refused(&mut state, &b, HEIGHT, "Invalid ML-DSA-65 signature");
}

#[test]
fn a_signature_does_not_carry_over_to_changed_outputs() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let honest = spend(&key, &[op], vec![out(FUNDS - 5_000, [2u8; 32])]);
    assert!(state.validate_transaction(&honest, HEIGHT, false).is_ok());

    let mut redirected = honest.clone();
    redirected.outputs[0].public_key_hash = [6u8; 32];
    let mut repriced = honest;
    repriced.outputs[0].value -= 1;

    for tx in [redirected, repriced] {
        assert_tx_refused(&state, &tx, HEIGHT, "Invalid signature");
        let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
        assert_block_refused(&mut state, &b, HEIGHT, "Invalid ML-DSA-65 signature");
    }
}

#[test]
fn a_missing_witness_is_refused_outside_historical_sync() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let mut tx = spend(&key, &[op], vec![out(FUNDS - 5_000, [2u8; 32])]);
    tx.witnesses.clear();
    assert_tx_refused(&state, &tx, HEIGHT, "one witness per input");
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), tx]);
    assert_block_refused(&mut state, &b, HEIGHT, "Invalid ML-DSA-65 signature");
}

#[test]
fn one_bad_signature_sinks_the_whole_block() {
    let key = Key::new(1);
    let (mut state, first) = funded(&key);
    let second = OutPoint { tx_hash: [8u8; 32], vout: 0 };
    state.unspent_outputs.insert(
        second.clone(),
        UtxoRecord { output: out(FUNDS, key.pkh()), height: 1, is_coinbase: false },
    );
    let a = spend(&key, &[first], vec![out(FUNDS - 5_000, [2u8; 32])]);
    let b = spend(&key, &[second], vec![out(FUNDS - 5_000, [3u8; 32])]);
    let cb = coinbase(HEIGHT, REWARD, [9u8; 32]);

    let honest = block(vec![cb.clone(), a.clone(), b.clone()]);
    assert!(state.clone().process_block(&honest, HEIGHT, false).is_ok());

    let mut forged = b;
    forged.witnesses[0].signature[0] ^= 1;
    let bad = block(vec![cb, a, forged]);
    assert_block_refused(&mut state, &bad, HEIGHT, "Invalid ML-DSA-65 signature");
}

// ---------------------------------------------------------------------------
// Reorganisation
// ---------------------------------------------------------------------------

#[test]
fn disconnecting_a_block_restores_the_utxo_set_exactly() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let before = snapshot(&state);

    let parent = spend(&key, &[op], vec![out(FUNDS - 5_000, key.pkh())]);
    let child = spend(&key, &[outpoint(&parent, 0)], vec![out(FUNDS - 10_000, [2u8; 32])]);
    let b = block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), parent, child]);

    let undo = state.process_block(&b, HEIGHT, false).unwrap();
    assert_ne!(snapshot(&state), before);
    state.disconnect_block(&undo).unwrap();
    assert_eq!(snapshot(&state), before);
}

#[test]
fn disconnecting_two_blocks_in_reverse_order_restores_the_utxo_set() {
    let key = Key::new(1);
    let (mut state, op) = funded(&key);
    let before = snapshot(&state);

    let first = spend(&key, &[op], vec![out(FUNDS - 5_000, key.pkh())]);
    let second = spend(&key, &[outpoint(&first, 0)], vec![out(FUNDS - 10_000, [2u8; 32])]);

    let undo_first = state
        .process_block(&block(vec![coinbase(HEIGHT, REWARD, [9u8; 32]), first]), HEIGHT, false)
        .unwrap();
    let after_first = snapshot(&state);
    let undo_second = state
        .process_block(&block(vec![coinbase(HEIGHT + 1, REWARD, [9u8; 32]), second]), HEIGHT + 1, false)
        .unwrap();

    state.disconnect_block(&undo_second).unwrap();
    assert_eq!(snapshot(&state), after_first);
    state.disconnect_block(&undo_first).unwrap();
    assert_eq!(snapshot(&state), before);
}
