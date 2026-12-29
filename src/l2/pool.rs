// src/l2/pool.rs
// L2 transactions on their way into the mempool, and out of it when the chain
// moves on.
//
// An ordinary transaction goes stale only when an input is spent. An L2
// transaction can go stale with every input unspent: a forced exit whose root is
// too old, an expired deposit, anything from before a freeze. One of those in a
// template makes the miner's own block invalid, so every new tip is followed by
// a reconciliation, before the next template is built.

use std::collections::HashSet;
use std::sync::Mutex;

use tokio::sync::{mpsc, oneshot, Semaphore};

use super::{is_l2, rules};
use crate::mempool::blind_box::{MempoolError, QuantumMempool};
use crate::transaction::Transaction;
use crate::utxo::UtxoCommand;

/// Smallest fee that is relayed, as for any transaction.
pub const MIN_FEE: u64 = 1_000;

/// Proofs checked at once. They take every core already.
static VERIFIERS: Semaphore = Semaphore::const_new(2);

/// Why a transaction was not admitted.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// It cannot be read. No honest peer relays it.
    Malformed(&'static str),
    /// A signature or a proof is wrong. No honest peer relays it.
    Invalid(&'static str),
    /// It does not fit the chain as this node sees it, which can happen to
    /// anyone.
    Context(&'static str),
    FeeTooLow(u64),
    Mempool(MempoolError),
    Unavailable,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Refusal::Malformed(e) | Refusal::Invalid(e) | Refusal::Context(e) => f.write_str(e),
            Refusal::FeeTooLow(fee) => write!(f, "min relay fee not met ({fee} < {MIN_FEE} sats)"),
            Refusal::Mempool(e) => write!(f, "mempool rejected the transaction: {e:?}"),
            Refusal::Unavailable => f.write_str("the node is shutting down"),
        }
    }
}

async fn check(
    utxo: &mpsc::Sender<UtxoCommand>,
    tx: &Transaction,
    height: u64,
) -> Result<u64, Refusal> {
    let (resp, answer) = oneshot::channel();
    let command = UtxoCommand::CheckL2 { tx: tx.clone(), height, resp };
    utxo.send(command).await.map_err(|_| Refusal::Unavailable)?;
    answer.await.map_err(|_| Refusal::Unavailable)?.map_err(Refusal::Context)
}

/// Takes an L2 transaction into the mempool and returns its fee. `next_height`
/// gives the height of the next block.
///
/// The cheap checks come first, and the proofs run outside the actor, which
/// would otherwise hold up the chain.
pub async fn admit(
    utxo: &mpsc::Sender<UtxoCommand>,
    mempool: &Mutex<QuantumMempool>,
    next_height: impl Fn() -> u64,
    tx: Transaction,
) -> Result<u64, Refusal> {
    rules::decode(&tx).map_err(Refusal::Malformed)?;
    let fee = check(utxo, &tx, next_height()).await?;
    if fee < MIN_FEE {
        return Err(Refusal::FeeTooLow(fee));
    }
    lock(mempool).would_admit(&tx, fee).map_err(Refusal::Mempool)?;

    let permit = VERIFIERS.acquire().await.map_err(|_| Refusal::Unavailable)?;
    let copy = tx.clone();
    tokio::task::spawn_blocking(move || rules::verify_alone(&copy))
        .await
        .map_err(|_| Refusal::Unavailable)?
        .map_err(Refusal::Invalid)?;
    drop(permit);

    let (resp, answer) = oneshot::channel();
    let command = UtxoCommand::ValidateMempoolTx {
        tx: tx.clone(),
        current_height: next_height(),
        crypto_pre_verified: true,
        resp,
    };
    utxo.send(command).await.map_err(|_| Refusal::Unavailable)?;
    let fee = answer.await.map_err(|_| Refusal::Unavailable)?.map_err(Refusal::Context)?;
    lock(mempool).add_transaction(tx.clone(), fee).map_err(Refusal::Mempool)?;

    // A block may have arrived since the last check, and its reconciliation may
    // have run before the transaction was there to be seen.
    if let Err(refusal) = check(utxo, &tx, next_height()).await {
        lock(mempool).remove_with_descendants(&HashSet::from([tx.calculate_id()]));
        return Err(refusal);
    }
    Ok(fee)
}

fn lock(mempool: &Mutex<QuantumMempool>) -> std::sync::MutexGuard<'_, QuantumMempool> {
    mempool.lock().unwrap_or_else(|e| e.into_inner())
}

fn l2_transactions(mempool: &Mutex<QuantumMempool>) -> Vec<Transaction> {
    lock(mempool).tx_pool.values().filter(|e| is_l2(&e.tx)).map(|e| e.tx.clone()).collect()
}

fn drop_stale(mempool: &Mutex<QuantumMempool>, stale: Vec<[u8; 32]>) {
    if !stale.is_empty() {
        tracing::info!("[INFO] Mempool: Dropped {} L2 transactions the new tip made stale.", stale.len());
        lock(mempool).remove_with_descendants(&stale.into_iter().collect());
    }
}

/// Drops the L2 transactions that a block at `next_height` could not hold.
pub async fn reconcile(
    utxo: &mpsc::Sender<UtxoCommand>,
    mempool: &Mutex<QuantumMempool>,
    next_height: u64,
) {
    let txs = l2_transactions(mempool);
    if txs.is_empty() {
        return;
    }
    let (resp, answer) = oneshot::channel();
    if utxo.send(UtxoCommand::ReconcileL2 { txs, height: next_height, resp }).await.is_ok() {
        drop_stale(mempool, answer.await.unwrap_or_default());
    }
}

/// [`reconcile`] for the threads that apply blocks.
pub fn reconcile_blocking(
    utxo: &mpsc::Sender<UtxoCommand>,
    mempool: &Mutex<QuantumMempool>,
    next_height: u64,
) {
    let txs = l2_transactions(mempool);
    if txs.is_empty() {
        return;
    }
    let (resp, answer) = oneshot::channel();
    if utxo.blocking_send(UtxoCommand::ReconcileL2 { txs, height: next_height, resp }).is_ok() {
        drop_stale(mempool, answer.blocking_recv().unwrap_or_default());
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::super::{Destination, Envelope};
    use super::*;
    use crate::block::Block;
    use crate::transaction::{OutPoint, TxIn, TxOut};
    use crate::utxo::{UtxoActor, UtxoUndoLog};
    use qbtc_l2_merkle_air::batch::{prove_openings, Opening};
    use qbtc_l2_merkle_air::qbtc_l2_state::hash::Hasher;
    use qbtc_l2_merkle_air::qbtc_l2_state::state::{rollup_genesis, StateTree};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;

    /// Enough for the largest transaction here at the relay rate.
    const FEE: u64 = 1_500_000;

    struct Started {
        state: crate::utxo::UtxoState,
        /// Height of the next block.
        next: u64,
        /// Two forced exits of the same account, and two deposits: the second
        /// expires with the next block.
        force: [Transaction; 2],
        deposit: Transaction,
        short: Transaction,
    }

    /// An L2 with one account besides the operator's, as a block left it.
    fn started() -> &'static Started {
        static ONCE: OnceLock<Started> = OnceLock::new();
        ONCE.get_or_init(|| {
            let (operator, alice) = (key(1), key(2));
            let mut chain = Chain::new();
            let g = genesis(&mut chain, &operator);
            chain.mine(&[g.build()]);
            let to = Destination::New { owner_pkh: alice.hash, auth_root: [0x0303_0303; 8] };
            let expiry = chain.height + 9;
            let d = deposit(&mut chain, &alice, to, 1_000_000, expiry);
            let td = d.build();
            chain.mine(&[td.clone()]);
            let mut tree: StateTree =
                rollup_genesis(&Hasher::new(), 30, operator.hash, root_of(9)).unwrap();
            let open = Opening { index: 1, amount: 1_000_000, auth_root: root_of(3), owner: alice.hash };
            let seg = prove_openings(&mut tree, &Hasher::new(), &[open], &payouts(&[]));
            let b = batch(&chain, &[(&d, op(&td, 0))], vec![seg], None, vec![]);
            chain.mine(&[b.build()]);

            let next = chain.height + 1;
            let paying = |d: &Draft| edit(d, |d| d.rest[0].value -= FEE);
            let force = [0, 1].map(|_| paying(&force(&mut chain, &tree, 1, &alice)));
            let to = Destination::Existing { index: 1 };
            let mut build = |expiry| paying(&deposit(&mut chain, &alice, to, 5_000, expiry));
            let (deposit, short) = (build(next + 50), build(next));
            Started { state: chain.state, next, force, deposit, short }
        })
    }

    struct Node {
        utxo: mpsc::Sender<UtxoCommand>,
        mempool: Mutex<QuantumMempool>,
        next: AtomicU64,
    }

    impl Node {
        fn new() -> Self {
            let (utxo, receiver) = mpsc::channel(16);
            UtxoActor::with_l2_height(started().state.clone(), receiver, START).run();
            let mempool = Mutex::new(QuantumMempool::new());
            Self { utxo, mempool, next: AtomicU64::new(started().next) }
        }

        async fn admit(&self, tx: &Transaction) -> Result<u64, Refusal> {
            admit(&self.utxo, &self.mempool, || self.next.load(Ordering::Relaxed), tx.clone()).await
        }

        fn template(&self) -> Vec<Transaction> {
            lock(&self.mempool).get_txs_for_mining()
        }

        fn size(&self) -> usize {
            lock(&self.mempool).tx_pool.len()
        }

        /// Mine a block the way the node does.
        async fn mine(&self, txs: Vec<Transaction>) -> Result<UtxoUndoLog, &'static str> {
            let height = self.next.load(Ordering::Relaxed);
            let mut all = vec![Transaction {
                inputs: vec![TxIn { previous_output_hash: [0; 32], vout: height as u32 }],
                outputs: vec![TxOut { value: 1, public_key_hash: [1; 32], recovery: None }],
                witnesses: vec![],
            }];
            all.extend(txs);
            let block = Block::new([1; 32], all, crate::consensus::MAX_TARGET, 0);
            let (resp, answer) = oneshot::channel();
            let command =
                UtxoCommand::ApplyBlock { block: block.clone(), height, is_historical: false, resp };
            self.utxo.send(command).await.unwrap();
            let undo = answer.await.unwrap()?;
            self.next.store(height + 1, Ordering::Relaxed);
            lock(&self.mempool).atomic_sweep(&block.transactions);
            reconcile(&self.utxo, &self.mempool, height + 1).await;
            Ok(undo)
        }
    }

    fn with_envelope(tx: &Transaction, change: impl FnOnce(&mut Envelope)) -> Transaction {
        let mut tx = tx.clone();
        let mut envelope = Envelope::of(&tx).unwrap().unwrap();
        change(&mut envelope);
        *tx.witnesses.last_mut().unwrap() = envelope.to_witness();
        tx
    }

    #[tokio::test]
    async fn a_good_transaction_goes_from_the_mempool_into_a_block() {
        let (s, node) = (started(), Node::new());
        assert_eq!(node.admit(&s.deposit).await, Ok(FEE + 1_000));
        let again = node.admit(&s.deposit).await;
        assert_eq!(again, Err(Refusal::Mempool(MempoolError::AlreadyExists)));
        assert_eq!(node.admit(&s.force[0]).await, Ok(FEE + 1_000));
        let template = node.template();
        assert_eq!(template.len(), 2);
        node.mine(template).await.unwrap();
        assert_eq!(node.size(), 0);
    }

    /// A peer is only punished for what no honest node could have relayed.
    #[tokio::test]
    async fn a_refusal_says_whose_fault_it_is() {
        let (s, node) = (started(), Node::new());
        let malformed = |r| matches!(r, Err(Refusal::Malformed(_)));
        let invalid = |r| matches!(r, Err(Refusal::Invalid(_)));
        let context = |r| matches!(r, Err(Refusal::Context(_)));

        let mut unsigned = s.deposit.clone();
        unsigned.witnesses[0].signature[100] ^= 1;
        assert!(invalid(node.admit(&unsigned).await));
        let mut empty = s.deposit.clone();
        empty.witnesses[0].signature.clear();
        empty.witnesses[0].public_key.clear();
        assert!(context(node.admit(&empty).await));

        let force = &s.force[0];
        assert!(malformed(node.admit(&with_envelope(force, |e| e.payload.truncate(300))).await));
        let mut version = force.clone();
        version.witnesses[1].signature[3] = 9;
        assert!(malformed(node.admit(&version).await));
        // Someone else's envelope under the same id: the output does not commit
        // to it, and no proof is looked at.
        let swapped = with_envelope(force, |e| e.log_height = 7);
        assert!(context(node.admit(&swapped).await));

        let mut gone = s.deposit.clone();
        gone.inputs[0].vout = 99;
        assert!(context(node.admit(&gone).await));

        // The same proof for another height, committed to and signed.
        let alice = key(2);
        let record = Envelope::of(force).unwrap().unwrap();
        let old = crate::l2::proof::Force::from_payload(&record.payload).unwrap();
        let ticket = crate::l2::Ticket::Force {
            index: 1,
            counter: old.record.counter,
            refund_pkh: alice.hash,
            env: [0; 32],
        };
        let op = OutPoint {
            tx_hash: force.inputs[0].previous_output_hash,
            vout: force.inputs[0].vout,
        };
        let draft = Draft {
            inputs: vec![(op, Some(alice.clone()))],
            first: First::Ticket { value: super::rules::FORCE_BOND, ticket },
            rest: vec![force.outputs[1].clone()],
            envelope: Envelope { log_height: 7, ..record },
        };
        assert!(invalid(node.admit(&draft.build()).await));

        let cheap = edit(&draft, |d| {
            d.envelope.log_height = 6;
            d.rest[0].value += FEE + 500;
        });
        assert_eq!(node.admit(&cheap).await, Err(Refusal::FeeTooLow(500)));
        let slow = edit(&draft, |d| {
            d.envelope.log_height = 6;
            d.rest[0].value += FEE;
        });
        let refusal = node.admit(&slow).await;
        assert_eq!(refusal, Err(Refusal::Mempool(MempoolError::FeeTooLow)));
        assert_eq!(node.size(), 0);
    }

    /// Both are valid alone, and a block with both is not.
    #[tokio::test]
    async fn a_template_holds_one_forced_exit_of_an_account() {
        let (s, node) = (started(), Node::new());
        for tx in &s.force {
            node.admit(tx).await.unwrap();
        }
        assert!(node.mine(s.force.to_vec()).await.is_err());
        let template = node.template();
        assert_eq!(template.len(), 1);
        node.mine(template).await.unwrap();
        // The other one is stale now, though its input is still there.
        assert_eq!(node.size(), 0);
    }

    #[tokio::test]
    async fn a_new_tip_drops_what_it_made_stale() {
        let (s, node) = (started(), Node::new());
        node.admit(&s.short).await.unwrap();
        node.admit(&s.deposit).await.unwrap();
        node.mine(vec![]).await.unwrap();
        let left = node.template();
        let ids: Vec<_> = left.iter().map(|tx| tx.calculate_id()).collect();
        assert_eq!(ids, [s.deposit.calculate_id()]);
        assert!(node.mine(vec![s.short.clone()]).await.is_err());
        node.mine(left).await.unwrap();
    }

    /// The tip moves while the transaction is on its way in, after its last
    /// check and before it is in the pool.
    #[tokio::test]
    async fn a_block_during_admission_does_not_leave_a_stale_transaction() {
        let (s, node) = (started(), Node::new());
        let asked = AtomicU64::new(0);
        let next = || s.next + (asked.fetch_add(1, Ordering::Relaxed) >= 2) as u64;
        let result = admit(&node.utxo, &node.mempool, next, s.short.clone()).await;
        assert_eq!(asked.load(Ordering::Relaxed), 3);
        assert_eq!(result, Err(Refusal::Context("L2: deposit expiry out of range.")));
        assert_eq!(node.size(), 0);
    }

    #[test]
    fn a_refund_and_an_ordinary_transaction_take_no_slot() {
        let s = started();
        assert_eq!(super::super::slot(&s.force[0]), Some(super::super::Slot::Force(1)));
        assert_eq!(super::super::slot(&s.deposit), None);
        let mut short = s.force[0].clone();
        short.witnesses[1].signature.truncate(41);
        assert_eq!(super::super::slot(&short), None);
        short.witnesses.pop();
        assert_eq!(super::super::slot(&short), None);
    }
}
