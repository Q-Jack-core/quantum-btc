// src/l2/testkit.rs
// Builds L2 transactions and a chain to try them on, for the tests.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use qbtc_l2_merkle_air::batch::Segment;
use qbtc_l2_merkle_air::qbtc_l2_state::hash::{Digest as Root, Hasher};
use qbtc_l2_merkle_air::qbtc_l2_state::state::{rollup_genesis, StateTree};
use qbtc_l2_merkle_air::verifier::{digest_from_bytes, digest_to_bytes, prove_exits};

use super::proof::{Batch, Force, Moved};
use super::rules::{plain, FORCE_BOND};
use super::{
    envelope_hash, payouts_hash, pool_commitment, pool_output, ticket_output, Destination,
    Envelope, Kind, Ticket, DEPOSIT_PREIMAGE_LEN,
};
use crate::block::Block;
use crate::crypto::ml_dsa::{generate_deterministic_keypair, sign_message};
use crate::transaction::{OutPoint, Transaction, TxIn, TxOut, TxWitness};
use crate::utxo::{UtxoRecord, UtxoState, UtxoUndoLog};

pub(crate) const START: u64 = 1_000;
pub(crate) const COIN: u64 = 10_000_000;

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) public: Vec<u8>,
    pub(crate) secret: Vec<u8>,
    pub(crate) hash: [u8; 32],
}

pub(crate) fn key(seed: u8) -> Key {
    let (public, secret) = generate_deterministic_keypair(&[seed; 32]);
    Key { hash: Sha256::digest(&public).into(), public, secret }
}

pub(crate) fn root_of(bytes: u8) -> Root {
    digest_from_bytes(&[bytes; 32]).unwrap()
}

/// An L2 transaction before the parts that depend on each other are filled
/// in: the envelope's hash goes into output 0, and the signatures cover it.
#[derive(Clone)]
pub(crate) struct Draft {
    pub(crate) inputs: Vec<(OutPoint, Option<Key>)>,
    /// Output 0, from the envelope's hash.
    pub(crate) first: First,
    pub(crate) rest: Vec<TxOut>,
    pub(crate) envelope: Envelope,
}

#[derive(Clone)]
pub(crate) enum First {
    Pool { value: u64, root: [u8; 32], batch_no: u64, frozen: bool },
    Ticket { value: u64, ticket: Ticket },
    None,
}

impl Draft {
    pub(crate) fn build(&self) -> Transaction {
        let witness = self.envelope.to_witness();
        let env = envelope_hash(&witness);
        let mut outputs = match &self.first {
            First::Pool { value, root, batch_no, frozen } => {
                vec![pool_output(*value, pool_commitment(root, *batch_no, *frozen, &env))]
            }
            First::Ticket { value, ticket } => {
                let mut ticket = *ticket;
                match &mut ticket {
                    Ticket::Deposit { env: e, .. } | Ticket::Force { env: e, .. } => *e = env,
                }
                vec![ticket_output(*value, &ticket)]
            }
            First::None => vec![],
        };
        outputs.extend(self.rest.iter().cloned());
        let mut tx = Transaction { inputs: vec![], outputs, witnesses: vec![] };
        for (op, _) in &self.inputs {
            tx.inputs.push(TxIn { previous_output_hash: op.tx_hash, vout: op.vout });
        }
        let id = tx.calculate_id();
        for (_, key) in &self.inputs {
            tx.witnesses.push(match key {
                Some(k) => TxWitness {
                    signature: sign_message(&id, &k.secret),
                    public_key: k.public.clone(),
                },
                None => TxWitness { signature: vec![], public_key: vec![] },
            });
        }
        tx.witnesses.push(witness);
        tx
    }
}

pub(crate) fn envelope(kind: Kind, log_height: u8, payload: Vec<u8>) -> Envelope {
    Envelope { kind, log_height, payload, data: vec![] }
}

pub(crate) fn op(tx: &Transaction, vout: u32) -> OutPoint {
    OutPoint { tx_hash: tx.calculate_id(), vout }
}

pub(crate) type Ledger = BTreeMap<([u8; 32], u32), (u64, [u8; 32], u64)>;

pub(crate) struct Chain {
    pub(crate) state: UtxoState,
    pub(crate) height: u64,
    pub(crate) undo: Vec<(UtxoUndoLog, Ledger, super::state::L2State)>,
    pub(crate) coins: u8,
}

impl Chain {
    pub(crate) fn new() -> Self {
        Self { state: UtxoState::new(), height: START - 1, undo: vec![], coins: 0 }
    }

    pub(crate) fn ledger(&self) -> Ledger {
        let all = self.state.unspent_outputs.iter();
        all.map(|(o, r)| ((o.tx_hash, o.vout), (r.output.value, r.output.public_key_hash, r.height)))
            .collect()
    }

    /// A spendable output of `k`, from nowhere.
    pub(crate) fn coin(&mut self, k: &Key) -> OutPoint {
        self.coins += 1;
        let op = OutPoint { tx_hash: [self.coins; 32], vout: 7 };
        let record = UtxoRecord { output: plain(COIN, k.hash), height: 1, is_coinbase: false };
        self.state.unspent_outputs.insert(op.clone(), record);
        op
    }

    pub(crate) fn try_at(&mut self, height: u64, txs: &[Transaction]) -> Result<UtxoUndoLog, &'static str> {
        let mut all = vec![Transaction {
            inputs: vec![TxIn { previous_output_hash: [0; 32], vout: height as u32 }],
            outputs: vec![plain(1, [1; 32])],
            witnesses: vec![],
        }];
        all.extend_from_slice(txs);
        let block = Block::new([1; 32], all, crate::consensus::MAX_TARGET, 0);
        self.state.process_block_with(&block, height, false, true, START)
    }

    /// The mempool's opinion of a transaction for the block at `height`.
    pub(crate) fn pooled(&self, height: u64, tx: &Transaction) -> Result<u64, &'static str> {
        if super::is_l2(tx) {
            let full = self.state.validate_l2(tx, height, START, true);
            // The two halves the node runs apart say what the whole does.
            let halves = self
                .state
                .validate_l2(tx, height, START, false)
                .and_then(|fee| super::rules::verify_alone(tx).map(|()| fee));
            assert_eq!(full.is_ok(), halves.is_ok(), "{full:?} {halves:?}");
            full
        } else {
            self.state.validate_transaction(tx, height, false)
        }
    }

    pub(crate) fn mine(&mut self, txs: &[Transaction]) {
        self.mine_at(self.height + 1, txs)
    }

    pub(crate) fn mine_at(&mut self, height: u64, txs: &[Transaction]) {
        let before = (self.ledger(), self.state.l2.clone());
        for tx in txs.iter().filter(|_| height >= START) {
            self.pooled(height, tx).expect("the mempool should take what a block can hold");
            // As after the mempool: the block relies on what was checked then.
            self.state.verified_tx_cache.insert(tx.calculate_witness_hash());
        }
        let undo = self.try_at(height, txs).expect("the block should be valid");
        self.height = height;
        self.undo.push((undo, before.0, before.1));
    }

    #[track_caller]
    pub(crate) fn refused(&mut self, txs: &[Transaction], reason: &str) {
        self.refused_at(self.height + 1, txs, reason)
    }

    #[track_caller]
    pub(crate) fn refused_at(&mut self, height: u64, txs: &[Transaction], reason: &str) {
        let before = (self.ledger(), self.state.l2.clone());
        let error = self.try_at(height, txs).err().expect("the block should be refused");
        assert!(error.contains(reason), "expected `{reason}`, got `{error}`");
        assert!(before == (self.ledger(), self.state.l2.clone()), "a refused block left a trace");
        let [tx] = txs else { return };
        assert!(self.pooled(height, tx).is_err(), "the mempool took what no block can hold");
        // Having been checked once excuses signatures and proofs and nothing else.
        if !error.contains("signature") && !error.contains("does not verify") {
            self.state.verified_tx_cache.insert(tx.calculate_witness_hash());
            assert_eq!(self.try_at(height, txs).err(), Some(error));
            self.state.verified_tx_cache.clear();
        }
    }

    pub(crate) fn meta(&self) -> &super::state::L2Meta {
        self.state.l2.meta.as_ref().unwrap()
    }

    pub(crate) fn pool_value(&self) -> u64 {
        self.state.unspent_outputs[&self.meta().pool].output.value
    }
}

pub(crate) fn genesis(chain: &mut Chain, operator: &Key) -> Draft {
    let tree = rollup_genesis(&Hasher::new(), 30, operator.hash, root_of(9)).unwrap();
    let payload = [operator.hash, [9; 32]].concat();
    Draft {
        inputs: vec![(chain.coin(operator), Some(operator.clone()))],
        first: First::Pool { value: 0, root: digest_to_bytes(&tree.root()), batch_no: 0, frozen: false },
        rest: vec![plain(COIN - 1_000, operator.hash)],
        envelope: envelope(Kind::Genesis, 0, payload),
    }
}

pub(crate) fn deposit(chain: &mut Chain, from: &Key, to: Destination, value: u64, expiry: u64) -> Draft {
    let ticket =
        Ticket::Deposit { to, refund_pkh: from.hash, expiry_height: expiry, env: [0; 32] };
    let mut payload = ticket.to_preimage();
    payload.truncate(DEPOSIT_PREIMAGE_LEN - 32);
    Draft {
        inputs: vec![(chain.coin(from), Some(from.clone()))],
        first: First::Ticket { value, ticket },
        rest: vec![plain(COIN - value - 1_000, from.hash)],
        envelope: envelope(Kind::Deposit, 0, payload),
    }
}

/// The ticket as it went into the chain, with its envelope's hash.
pub(crate) fn shown(draft: &Draft) -> Ticket {
    let First::Ticket { mut ticket, .. } = draft.first else { panic!("not a ticket") };
    match &mut ticket {
        Ticket::Deposit { env, .. } | Ticket::Force { env, .. } => {
            *env = envelope_hash(&draft.envelope.to_witness())
        }
    }
    ticket
}

pub(crate) fn force(chain: &mut Chain, tree: &StateTree, index: u32, owner: &Key) -> Draft {
    let (records, log_height, proof) = prove_exits(tree, &[index]);
    let record = records[0].clone();
    let ticket =
        Ticket::Force { index, counter: record.counter, refund_pkh: owner.hash, env: [0; 32] };
    let force =
        Force { root: digest_to_bytes(&tree.root()), record, refund_pkh: owner.hash, proof };
    Draft {
        inputs: vec![(chain.coin(owner), Some(owner.clone()))],
        first: First::Ticket { value: FORCE_BOND, ticket },
        rest: vec![plain(COIN - FORCE_BOND - 1_000, owner.hash)],
        envelope: envelope(Kind::Force, log_height as u8, force.to_payload()),
    }
}

pub(crate) fn batch(
    chain: &Chain,
    tickets: &[(&Draft, OutPoint)],
    segments: Vec<Segment>,
    moved: Option<Moved>,
    rest: Vec<TxOut>,
) -> Draft {
    let meta = chain.meta();
    let tickets_shown = tickets.iter().map(|(d, _)| shown(d)).collect();
    let batch = Batch { old_root: meta.root, tickets: tickets_shown, segments, moved };
    let e = batch.effects().unwrap();
    let mut inputs = vec![(meta.pool.clone(), None)];
    inputs.extend(tickets.iter().map(|(_, op)| (op.clone(), None)));
    Draft {
        inputs,
        first: First::Pool {
            value: chain.pool_value() + e.deposits - e.exits - e.fees,
            root: e.new_root,
            batch_no: meta.batch_no + 1,
            frozen: false,
        },
        rest,
        envelope: envelope(Kind::Batch, 0, batch.to_payload()),
    }
}

pub(crate) fn payouts(rest: &[TxOut]) -> [u8; 32] {
    let mut outputs = vec![plain(0, [0; 32])];
    outputs.extend_from_slice(rest);
    payouts_hash(&outputs)
}

pub(crate) fn refund(ticket: &Draft, at: &OutPoint, value: u64, by: &Key) -> Draft {
    Draft {
        inputs: vec![(at.clone(), Some(by.clone()))],
        first: First::None,
        rest: vec![plain(value - 1_000, by.hash)],
        envelope: envelope(Kind::Refund, 0, shown(ticket).to_preimage()),
    }
}

pub(crate) fn edit(draft: &Draft, change: impl FnOnce(&mut Draft)) -> Transaction {
    let mut draft = draft.clone();
    change(&mut draft);
    draft.build()
}

/// Change the batch inside a draft, keeping the rest.
pub(crate) fn edit_batch(draft: &Draft, change: impl FnOnce(&mut Batch)) -> Transaction {
    edit(draft, |d| {
        let mut batch = Batch::from_payload(&d.envelope.payload).unwrap();
        change(&mut batch);
        d.envelope.payload = batch.to_payload();
    })
}

pub(crate) fn edit_batch_draft(draft: &Draft, change: impl FnOnce(&mut Batch)) -> Draft {
    let mut draft = draft.clone();
    let mut batch = Batch::from_payload(&draft.envelope.payload).unwrap();
    change(&mut batch);
    draft.envelope.payload = batch.to_payload();
    draft
}
