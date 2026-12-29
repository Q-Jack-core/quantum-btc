// src/l2/rules.rs
// What each L2 transaction has to look like, and what it does to the L2 state.
//
// Everything here depends on the chain: the committed root, open tickets,
// heights, the freeze. It runs for every transaction in every block. Whether
// the proofs are right depends on the transaction alone, so they come back as
// a Claim for the caller to check together with the signatures.

use std::collections::VecDeque;

use sha2::{Digest, Sha256};

use qbtc_l2_merkle_air::exit::PATH_LEVELS;
use qbtc_l2_merkle_air::qbtc_l2_state::hash::Hasher;
use qbtc_l2_merkle_air::qbtc_l2_state::state::rollup_genesis;
use qbtc_l2_merkle_air::verifier::{digest_from_bytes, digest_to_bytes};

use super::proof::{Batch, ExitRecord, Exodus, Force, Record, Step, UpdateKind};
use super::state::BlockWork;
use super::{
    custody_commitment, envelope_hash, is_custody, payouts_hash, pool_commitment, pool_output,
    ticket_output, Destination, Envelope, Kind, Ticket, DEPOSIT_PREIMAGE_LEN, MAX_ACCOUNTS,
};
use crate::transaction::{OutPoint, Transaction, TxOut};
use crate::utxo::UtxoRecord;

/// What a forced exit locks up. It pays for the batch that answers it if the
/// request turns out stale.
pub const FORCE_BOND: u64 = 350_000;

/// Longest a deposit can wait for a batch before it can be refunded.
pub const DEPOSIT_EXPIRY: u64 = 4_320;

/// Proofs a transaction rests on.
pub enum Claim {
    Force(Force, u8),
    Batch(Batch, [u8; 32]),
    Exodus(Exodus, u8),
}

impl Claim {
    pub fn verify(&self) -> Result<(), &'static str> {
        match self {
            Claim::Force(force, log_height) => force.verify(*log_height),
            Claim::Batch(batch, payouts) => batch.verify(payouts),
            Claim::Exodus(exodus, log_height) => exodus.verify(*log_height),
        }
    }
}

/// What is left to check once the rules are satisfied.
#[derive(Default)]
pub struct Checked {
    /// Inputs at the start that custody rules release, so nobody signs them.
    pub custody_inputs: usize,
    /// The key that has to sign input 0 in place of the output's own.
    pub refund_pkh: Option<[u8; 32]>,
    pub claim: Option<Claim>,
}

/// The L2's part in a transaction, from the activation height on. `spent` are
/// the outputs its inputs spend. The state in `work` has moved on success, and
/// is of no use after an error.
pub fn check(
    tx: &Transaction,
    txid: [u8; 32],
    spent: &[(OutPoint, UtxoRecord)],
    height: u64,
    activation: u64,
    work: &mut BlockWork,
) -> Result<Checked, &'static str> {
    let Some(envelope) = Envelope::of(tx)? else {
        if spent.iter().any(|(_, r)| is_custody(&r.output)) {
            return Err("L2: only an L2 transaction can spend a custody output.");
        }
        no_custody(&tx.outputs)?;
        return Ok(Checked::default());
    };
    let c = Context {
        tx,
        spent,
        height,
        activation,
        env: envelope_hash(&tx.witnesses[tx.inputs.len()]),
        created: OutPoint { tx_hash: txid, vout: 0 },
    };
    // Bytes that mean nothing would only be there to vary the envelope.
    // What a batch publishes is in its payload, where the proofs hold it.
    if !envelope.data.is_empty() {
        return Err("L2: the envelope's data field is not used.");
    }
    if !matches!(envelope.kind, Kind::Force | Kind::Exodus) && envelope.log_height != 0 {
        return Err("L2: this kind has no proof height.");
    }
    let checked = match envelope.kind {
        Kind::Genesis => c.genesis(&envelope.payload, work),
        Kind::Deposit => c.deposit(&envelope.payload, work),
        Kind::Force => c.force(&envelope, work),
        Kind::Batch => c.batch(&envelope.payload, work),
        Kind::Exodus => c.exodus(&envelope, work),
        Kind::Refund => c.refund(&envelope.payload, work),
    }?;
    // Custody inputs come first and carry nothing. A refund's is signed.
    let (custody, rest) = spent.split_at(checked.custody_inputs);
    if rest.iter().skip(checked.refund_pkh.is_some() as usize).any(|(_, r)| is_custody(&r.output)) {
        return Err("L2: transaction spends a custody output it has no claim to.");
    }
    let carries = |w: &crate::transaction::TxWitness| !w.signature.is_empty() || !w.public_key.is_empty();
    if tx.witnesses[..custody.len()].iter().any(carries) {
        return Err("L2: the witness of a custody input must be empty.");
    }
    Ok(checked)
}

/// Custody outputs exist only where a rule below puts them.
pub fn no_custody(outputs: &[TxOut]) -> Result<(), &'static str> {
    if outputs.iter().any(is_custody) {
        return Err("L2: transaction creates a custody output outside the rules.");
    }
    Ok(())
}

struct Context<'a> {
    tx: &'a Transaction,
    spent: &'a [(OutPoint, UtxoRecord)],
    height: u64,
    activation: u64,
    env: [u8; 32],
    /// The transaction's first output, where the one custody output goes.
    created: OutPoint,
}

impl Context<'_> {
    /// Output 0 is exactly this, and the ones after it are ordinary.
    fn creates(&self, output: TxOut) -> Result<(), &'static str> {
        if self.tx.outputs.first() != Some(&output) {
            return Err("L2: the custody output is not what the rules require.");
        }
        no_custody(&self.tx.outputs[1..])
    }

    fn genesis(&self, payload: &[u8], work: &mut BlockWork) -> Result<Checked, &'static str> {
        let (owner, auth) = payload
            .split_first_chunk::<32>()
            .and_then(|(owner, auth)| Some((*owner, <[u8; 32]>::try_from(auth).ok()?)))
            .ok_or("L2: genesis payload has the wrong length.")?;
        let auth = digest_from_bytes(&auth).ok_or("L2: key tree root is not canonical.")?;
        let tree = rollup_genesis(&Hasher::new(), PATH_LEVELS as u32, owner, auth)
            .map_err(|_| "L2: account 0 needs an owner.")?;
        let root = digest_to_bytes(&tree.root());
        self.creates(pool_output(0, pool_commitment(&root, 0, false, &self.env)))?;
        work.start(root, self.created.clone())?;
        Ok(Checked::default())
    }

    fn live<'w>(&self, work: &'w BlockWork) -> Result<&'w super::state::L2Meta, &'static str> {
        let meta = work.meta()?;
        if meta.frozen_at.is_some() {
            return Err("L2: frozen.");
        }
        Ok(meta)
    }

    fn deposit(&self, payload: &[u8], work: &BlockWork) -> Result<Checked, &'static str> {
        let meta = self.live(work)?;
        // The preimage ends in the hash of the envelope, which cannot be
        // inside the envelope. Everything before it is.
        if payload.len() != DEPOSIT_PREIMAGE_LEN - self.env.len() {
            return Err("L2: deposit payload has the wrong length.");
        }
        let ticket = Ticket::from_preimage(&[payload, &self.env].concat())?;
        let Ticket::Deposit { to, expiry_height, .. } = &ticket else {
            return Err("L2: not a deposit ticket.");
        };
        if matches!(to, Destination::Existing { index } if *index >= meta.next_index) {
            return Err("L2: deposit into an account that does not exist.");
        }
        if *expiry_height < self.height || *expiry_height > self.height + DEPOSIT_EXPIRY {
            return Err("L2: deposit expiry out of range.");
        }
        let value = self.tx.outputs.first().map_or(0, |o| o.value);
        if value == 0 {
            return Err("L2: deposit of nothing.");
        }
        self.creates(ticket_output(value, &ticket))?;
        Ok(Checked::default())
    }

    fn force(&self, envelope: &Envelope, work: &mut BlockWork) -> Result<Checked, &'static str> {
        let force = Force::from_payload(&envelope.payload)?;
        let ExitRecord { index, balance, counter, owner } = force.record;
        if !work.accepts_root(&force.root) {
            return Err("L2: forced exit against a root that is not recent.");
        }
        if balance == 0 {
            return Err("L2: forced exit of an empty account.");
        }
        // The owner's key itself has to sign. A recovery spend shows another.
        let by_owner = self.spent.first().is_some_and(|(_, r)| r.output.public_key_hash == owner)
            && key_hash(self.tx, 0) == owner;
        if !by_owner {
            return Err("L2: forced exit not signed by the account's owner.");
        }
        let ticket = Ticket::Force { index, counter, refund_pkh: force.refund_pkh, env: self.env };
        ticket.check()?;
        self.creates(ticket_output(FORCE_BOND, &ticket))?;
        work.open_force(index, counter, owner, self.created.clone())?;
        let claim = Some(Claim::Force(force, envelope.log_height));
        Ok(Checked { claim, ..Checked::default() })
    }

    /// The ticket output that input `at` spends, if `ticket` is what it
    /// committed to.
    fn ticket_record(&self, at: usize, ticket: &Ticket) -> Result<&UtxoRecord, &'static str> {
        let (_, record) = self.spent.get(at).ok_or("L2: a ticket has no input.")?;
        if record.output.public_key_hash != super::TICKET_PKH
            || custody_commitment(&record.output)? != ticket.commitment()
        {
            return Err("L2: input does not spend the ticket shown.");
        }
        // Anyone could make an output that looks like a ticket before the
        // rules applied.
        if record.height < self.activation {
            return Err("L2: ticket from before the activation.");
        }
        Ok(record)
    }

    fn batch(&self, payload: &[u8], work: &mut BlockWork) -> Result<Checked, &'static str> {
        let batch = Batch::from_payload(payload)?;
        let meta = self.live(work)?;
        if batch.old_root != meta.root {
            return Err("L2: batch does not start at the committed root.");
        }
        let pool_in = self.pool_value(&meta.pool)?;
        let (batch_no, mut next_index) = (meta.batch_no + 1, meta.next_index);

        // What the steps do, in order, for the tickets to be matched against.
        let (mut deposits, mut openings, mut exits) =
            (VecDeque::new(), VecDeque::new(), VecDeque::new());
        for segment in &batch.segments {
            let (kind, records) = match &segment.step {
                Step::Updates { kind, records, .. } => (kind, records),
                Step::Transfers { list, .. } => {
                    // As for a deposit below: money sent to an index nobody
                    // opened would block every opening from then on.
                    if list.iter().any(|e| e.sender.max(e.recipient) >= next_index) {
                        return Err("L2: transfer with an account that does not exist.");
                    }
                    continue;
                }
            };
            for record in records {
                match kind {
                    // A credit to an account nobody opened would leave a leaf
                    // that is not empty, and its index could never be opened.
                    UpdateKind::Deposit if record.index >= next_index => {
                        return Err("L2: batch credits an account that does not exist.");
                    }
                    UpdateKind::Deposit => deposits.push_back(record),
                    UpdateKind::Opening => {
                        if record.index != next_index || next_index >= MAX_ACCOUNTS {
                            return Err("L2: batch does not open the next account.");
                        }
                        next_index += 1;
                        openings.push_back(record);
                    }
                    UpdateKind::LiveExit => exits.push_back(record),
                }
            }
        }
        let mut moved: VecDeque<&ExitRecord> =
            batch.moved.iter().flat_map(|m| &m.records).collect();

        const UNMATCHED: &str = "L2: tickets and steps of the batch do not match.";
        let mut payouts = Vec::new();
        for (n, ticket) in batch.tickets.iter().enumerate() {
            let record = self.ticket_record(n + 1, ticket)?;
            match ticket {
                Ticket::Deposit { to, expiry_height, .. } => {
                    if self.height > *expiry_height {
                        return Err("L2: batch sweeps an expired deposit.");
                    }
                    let step: &Record = match to {
                        Destination::Existing { .. } => deposits.pop_front(),
                        Destination::New { .. } => openings.pop_front(),
                    }
                    .ok_or(UNMATCHED)?;
                    let same = match (to, &step.opened) {
                        (Destination::Existing { index }, None) => *index == step.index,
                        (Destination::New { owner_pkh, auth_root }, Some((auth, owner))) => {
                            let auth_bytes: Vec<u8> =
                                auth_root.iter().flat_map(|e| e.to_le_bytes()).collect();
                            owner == owner_pkh && digest_to_bytes(auth)[..] == auth_bytes[..]
                        }
                        _ => false,
                    };
                    if !same || step.amount != record.output.value {
                        return Err(UNMATCHED);
                    }
                }
                Ticket::Force { index, counter, refund_pkh, .. } => {
                    let request = work.close_force(*index)?;
                    if request.ticket != self.spent[n + 1].0 {
                        return Err("L2: not the account's open forced exit.");
                    }
                    if exits.front().is_some_and(|e| e.index == *index) {
                        let exit = exits.pop_front().ok_or(UNMATCHED)?;
                        if exit.old_counter != *counter {
                            return Err("L2: forced exit paid at another counter.");
                        }
                        payouts.push(plain(exit.amount, request.owner_pkh));
                        payouts.push(plain(record.output.value, *refund_pkh));
                    } else {
                        // Stale, so the bond is left to the batch.
                        let now = moved.pop_front().ok_or(UNMATCHED)?;
                        if now.index != *index || now.counter <= *counter {
                            return Err("L2: the forced exit is not stale.");
                        }
                    }
                }
            }
        }
        if !(deposits.is_empty() && openings.is_empty() && exits.is_empty() && moved.is_empty()) {
            return Err(UNMATCHED);
        }

        let effects = batch.effects()?;
        let pool_out = pool_in
            .checked_add(effects.deposits)
            .and_then(|v| v.checked_sub(effects.exits))
            .and_then(|v| v.checked_sub(effects.fees))
            .ok_or("L2: the pool cannot cover the batch.")?;
        let commitment = pool_commitment(&effects.new_root, batch_no, false, &self.env);
        self.creates(pool_output(pool_out, commitment))?;
        self.pays(&payouts)?;
        work.open_accounts(next_index)?;
        work.advance(effects.new_root, self.created.clone())?;
        Ok(Checked {
            custody_inputs: 1 + batch.tickets.len(),
            refund_pkh: None,
            claim: Some(Claim::Batch(batch, payouts_hash(&self.tx.outputs))),
        })
    }

    fn exodus(&self, envelope: &Envelope, work: &mut BlockWork) -> Result<Checked, &'static str> {
        let exodus = Exodus::from_payload(&envelope.payload)?;
        let meta = work.meta()?;
        if meta.frozen_at.is_none() {
            return Err("L2: not frozen.");
        }
        if exodus.root != meta.root {
            return Err("L2: exit against a root the L2 did not freeze at.");
        }
        let (mut pool, batch_no) = (self.pool_value(&meta.pool)?, meta.batch_no);
        let mut payouts = Vec::with_capacity(exodus.records.len());
        for record in &exodus.records {
            if record.balance == 0 {
                return Err("L2: exit of an empty account.");
            }
            work.claim(record.index)?;
            pool = pool.checked_sub(record.balance).ok_or("L2: the pool cannot cover the exits.")?;
            payouts.push(plain(record.balance, record.owner));
        }
        self.creates(pool_output(pool, pool_commitment(&exodus.root, batch_no, true, &self.env)))?;
        self.pays(&payouts)?;
        if self.tx.outputs.len() > payouts.len() + 2 {
            return Err("L2: an exit may have one change output.");
        }
        work.replace_pool(self.created.clone())?;
        Ok(Checked {
            custody_inputs: 1,
            refund_pkh: None,
            claim: Some(Claim::Exodus(exodus, envelope.log_height)),
        })
    }

    fn refund(&self, payload: &[u8], work: &mut BlockWork) -> Result<Checked, &'static str> {
        let ticket = Ticket::from_preimage(payload)?;
        if self.spent.len() != 1 {
            return Err("L2: a refund spends one ticket and nothing else.");
        }
        self.ticket_record(0, &ticket)?;
        no_custody(&self.tx.outputs)?;
        let frozen = work.meta()?.frozen_at.is_some();
        let refund_pkh = match ticket {
            Ticket::Deposit { expiry_height, refund_pkh, .. } => {
                if !frozen && self.height <= expiry_height {
                    return Err("L2: the deposit can still be swept.");
                }
                refund_pkh
            }
            Ticket::Force { index, refund_pkh, .. } => {
                if !frozen {
                    return Err("L2: the forced exit can still be answered.");
                }
                if work.close_force(index)?.ticket != self.spent[0].0 {
                    return Err("L2: not the account's open forced exit.");
                }
                refund_pkh
            }
        };
        Ok(Checked { refund_pkh: Some(refund_pkh), ..Checked::default() })
    }

    /// Value of the pool, which input 0 has to spend.
    fn pool_value(&self, pool: &OutPoint) -> Result<u64, &'static str> {
        match self.spent.first() {
            Some((op, record)) if op == pool => Ok(record.output.value),
            _ => Err("L2: input 0 does not spend the pool."),
        }
    }

    /// The outputs after the pool start with exactly these.
    fn pays(&self, payouts: &[TxOut]) -> Result<(), &'static str> {
        if !self.tx.outputs[1..].starts_with(payouts) {
            return Err("L2: payouts are missing or wrong.");
        }
        Ok(())
    }
}

fn plain(value: u64, public_key_hash: [u8; 32]) -> TxOut {
    TxOut { value, public_key_hash, recovery: None }
}

fn key_hash(tx: &Transaction, input: usize) -> [u8; 32] {
    Sha256::digest(&tx.witnesses[input].public_key).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::crypto::ml_dsa::{generate_deterministic_keypair, sign_message};
    use crate::l2::proof::Moved;
    use crate::l2::state::FORCE_WINDOW;
    use crate::transaction::{RecoveryInfo, TxIn, TxWitness};
    use crate::utxo::{UtxoState, UtxoUndoLog};
    use qbtc_l2_merkle_air::batch::{
        prove_deposits, prove_live_exits, prove_openings, prove_transfers, Opening, Segment,
    };
    use qbtc_l2_merkle_air::qbtc_l2_state::hash::Digest as Root;
    use qbtc_l2_merkle_air::qbtc_l2_state::keytree::Signer;
    use qbtc_l2_merkle_air::qbtc_l2_state::state::{StateTree, Transfer};
    use qbtc_l2_merkle_air::qbtc_l2_state::wots::Wots;
    use qbtc_l2_merkle_air::verifier::prove_exits;
    use std::collections::BTreeMap;

    const START: u64 = 1_000;
    const COIN: u64 = 10_000_000;

    #[derive(Clone)]
    struct Key {
        public: Vec<u8>,
        secret: Vec<u8>,
        hash: [u8; 32],
    }

    fn key(seed: u8) -> Key {
        let (public, secret) = generate_deterministic_keypair(&[seed; 32]);
        Key { hash: Sha256::digest(&public).into(), public, secret }
    }

    fn root_of(bytes: u8) -> Root {
        digest_from_bytes(&[bytes; 32]).unwrap()
    }

    /// An L2 transaction before the parts that depend on each other are filled
    /// in: the envelope's hash goes into output 0, and the signatures cover it.
    #[derive(Clone)]
    struct Draft {
        inputs: Vec<(OutPoint, Option<Key>)>,
        /// Output 0, from the envelope's hash.
        first: First,
        rest: Vec<TxOut>,
        envelope: Envelope,
    }

    #[derive(Clone)]
    enum First {
        Pool { value: u64, root: [u8; 32], batch_no: u64, frozen: bool },
        Ticket { value: u64, ticket: Ticket },
        None,
    }

    impl Draft {
        fn build(&self) -> Transaction {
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

    fn envelope(kind: Kind, log_height: u8, payload: Vec<u8>) -> Envelope {
        Envelope { kind, log_height, payload, data: vec![] }
    }

    fn op(tx: &Transaction, vout: u32) -> OutPoint {
        OutPoint { tx_hash: tx.calculate_id(), vout }
    }

    type Ledger = BTreeMap<([u8; 32], u32), (u64, [u8; 32], u64)>;

    struct Chain {
        state: UtxoState,
        height: u64,
        undo: Vec<(UtxoUndoLog, Ledger, super::super::state::L2State)>,
        coins: u8,
    }

    impl Chain {
        fn new() -> Self {
            Self { state: UtxoState::new(), height: START - 1, undo: vec![], coins: 0 }
        }

        fn ledger(&self) -> Ledger {
            let all = self.state.unspent_outputs.iter();
            all.map(|(o, r)| ((o.tx_hash, o.vout), (r.output.value, r.output.public_key_hash, r.height)))
                .collect()
        }

        /// A spendable output of `k`, from nowhere.
        fn coin(&mut self, k: &Key) -> OutPoint {
            self.coins += 1;
            let op = OutPoint { tx_hash: [self.coins; 32], vout: 7 };
            let record = UtxoRecord { output: plain(COIN, k.hash), height: 1, is_coinbase: false };
            self.state.unspent_outputs.insert(op.clone(), record);
            op
        }

        fn try_at(&mut self, height: u64, txs: &[Transaction]) -> Result<UtxoUndoLog, &'static str> {
            let mut all = vec![Transaction {
                inputs: vec![TxIn { previous_output_hash: [0; 32], vout: height as u32 }],
                outputs: vec![plain(1, [1; 32])],
                witnesses: vec![],
            }];
            all.extend_from_slice(txs);
            let block = Block::new([1; 32], all, crate::consensus::MAX_TARGET, 0);
            self.state.process_block_with(&block, height, false, true, START)
        }

        fn mine(&mut self, txs: &[Transaction]) {
            self.mine_at(self.height + 1, txs)
        }

        fn mine_at(&mut self, height: u64, txs: &[Transaction]) {
            let before = (self.ledger(), self.state.l2.clone());
            let undo = self.try_at(height, txs).expect("the block should be valid");
            self.height = height;
            self.undo.push((undo, before.0, before.1));
        }

        #[track_caller]
        fn refused(&mut self, txs: &[Transaction], reason: &str) {
            self.refused_at(self.height + 1, txs, reason)
        }

        #[track_caller]
        fn refused_at(&mut self, height: u64, txs: &[Transaction], reason: &str) {
            let before = (self.ledger(), self.state.l2.clone());
            let error = self.try_at(height, txs).err().expect("the block should be refused");
            assert!(error.contains(reason), "expected `{reason}`, got `{error}`");
            assert!(before == (self.ledger(), self.state.l2.clone()), "a refused block left a trace");
        }

        fn meta(&self) -> &super::super::state::L2Meta {
            self.state.l2.meta.as_ref().unwrap()
        }

        fn pool_value(&self) -> u64 {
            self.state.unspent_outputs[&self.meta().pool].output.value
        }
    }

    fn genesis(chain: &mut Chain, operator: &Key) -> Draft {
        let tree = rollup_genesis(&Hasher::new(), 30, operator.hash, root_of(9)).unwrap();
        let payload = [operator.hash, [9; 32]].concat();
        Draft {
            inputs: vec![(chain.coin(operator), Some(operator.clone()))],
            first: First::Pool { value: 0, root: digest_to_bytes(&tree.root()), batch_no: 0, frozen: false },
            rest: vec![plain(COIN - 1_000, operator.hash)],
            envelope: envelope(Kind::Genesis, 0, payload),
        }
    }

    fn deposit(chain: &mut Chain, from: &Key, to: Destination, value: u64, expiry: u64) -> Draft {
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
    fn shown(draft: &Draft) -> Ticket {
        let First::Ticket { mut ticket, .. } = draft.first else { panic!("not a ticket") };
        match &mut ticket {
            Ticket::Deposit { env, .. } | Ticket::Force { env, .. } => {
                *env = envelope_hash(&draft.envelope.to_witness())
            }
        }
        ticket
    }

    fn force(chain: &mut Chain, tree: &StateTree, index: u32, owner: &Key) -> Draft {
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

    fn batch(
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

    fn payouts(rest: &[TxOut]) -> [u8; 32] {
        let mut outputs = vec![plain(0, [0; 32])];
        outputs.extend_from_slice(rest);
        payouts_hash(&outputs)
    }

    fn refund(ticket: &Draft, at: &OutPoint, value: u64, by: &Key) -> Draft {
        Draft {
            inputs: vec![(at.clone(), Some(by.clone()))],
            first: First::None,
            rest: vec![plain(value - 1_000, by.hash)],
            envelope: envelope(Kind::Refund, 0, shown(ticket).to_preimage()),
        }
    }

    fn edit(draft: &Draft, change: impl FnOnce(&mut Draft)) -> Transaction {
        let mut draft = draft.clone();
        change(&mut draft);
        draft.build()
    }

    /// Change the batch inside a draft, keeping the rest.
    fn edit_batch(draft: &Draft, change: impl FnOnce(&mut Batch)) -> Transaction {
        edit(draft, |d| {
            let mut batch = Batch::from_payload(&d.envelope.payload).unwrap();
            change(&mut batch);
            d.envelope.payload = batch.to_payload();
        })
    }

    /// The whole life of an L2, with the ways to cheat tried at every step, and
    /// then undone block by block. One test, because each step rests on the
    /// proofs of the one before.
    #[test]
    fn an_l2_from_genesis_to_the_last_exit_and_back() {
        let h = Hasher::new();
        let (operator, alice, bob, thief) = (key(1), key(2), key(3), key(4));
        let mut chain = Chain::new();
        let signer = Signer::new(&h, Wots::W4, root_of(3), 4);
        let new = |owner: &Key, auth: Root| {
            let bytes = digest_to_bytes(&auth);
            Destination::New {
                owner_pkh: owner.hash,
                auth_root: core::array::from_fn(|i| {
                    u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap())
                }),
            }
        };

        // Genesis. Until then there is nothing to deposit into.
        let early = deposit(&mut chain, &alice, new(&alice, signer.root()), 500, START + 9);
        chain.refused(&[early.build()], "not started");
        let g = genesis(&mut chain, &operator);
        chain.refused_at(START - 1, &[edit(&g, |d| d.inputs[0].0.vout = 8)], "non-existent");
        chain.refused(&[edit(&g, |d| d.envelope.log_height = 6)], "no proof height");
        chain.refused(&[edit(&g, |d| d.envelope.data = vec![1])], "data field is not used");
        chain.refused(&[edit(&g, |d| d.envelope.payload[..32].fill(0))], "needs an owner");
        chain.refused(&[edit(&g, |d| d.envelope.payload.truncate(63))], "wrong length");
        chain.refused(&[edit(&g, |d| d.envelope.payload[0] ^= 1)], "not what the rules require");
        for change in [
            |f: &mut First| if let First::Pool { value, .. } = f { *value = 5 },
            |f: &mut First| if let First::Pool { batch_no, .. } = f { *batch_no = 1 },
            |f: &mut First| if let First::Pool { frozen, .. } = f { *frozen = true },
        ] {
            chain.refused(&[edit(&g, |d| change(&mut d.first))], "not what the rules require");
        }
        chain.mine(&[g.build()]);
        let again = genesis(&mut chain, &operator);
        chain.refused(&[again.build()], "already started");

        // Two deposits that open accounts, for Alice and Bob.
        let now = chain.height + 1;
        let a = deposit(&mut chain, &alice, new(&alice, signer.root()), 1_000_000, now + 50);
        let b = deposit(&mut chain, &bob, new(&bob, root_of(7)), 2_000_000, now + 50);
        let set_expiry = |d: &mut Draft, to: u64| {
            d.envelope.payload[109..117].copy_from_slice(&to.to_le_bytes());
            let First::Ticket { ticket: Ticket::Deposit { expiry_height, .. }, .. } = &mut d.first
            else { unreachable!() };
            *expiry_height = to;
        };
        chain.refused(&[edit(&a, |d| set_expiry(d, now - 1))], "expiry out of range");
        chain.refused(&[edit(&a, |d| set_expiry(d, now + DEPOSIT_EXPIRY + 1))], "expiry out of range");
        chain.refused(&[edit(&a, |d| if let First::Ticket { value, .. } = &mut d.first { *value = 0 })], "deposit of nothing");
        chain.refused(&[edit(&a, |d| d.envelope.payload[80] ^= 1)], "not what the rules require");
        chain.refused(&[edit(&a, |d| d.rest.push(ticket_output(9, &shown(&a))))], "outside the rules");
        chain.refused(&[edit(&a, |d| d.inputs[0].1 = Some(thief.clone()))], "signature");
        let missing = deposit(&mut chain, &bob, Destination::Existing { index: 1 }, 700, now + 9);
        chain.refused(&[missing.build()], "does not exist");
        let (ta, tb) = (a.build(), b.build());
        // The envelope is part of what was signed.
        let mut swapped = ta.clone();
        swapped.witnesses[1] = tb.witnesses[1].clone();
        chain.refused(&[swapped], "not what the rules require");
        chain.mine(&[ta.clone(), tb.clone()]);
        // Neither the owner of the money nor anyone else can take a ticket.
        let mut steal = Transaction {
            inputs: vec![TxIn { previous_output_hash: ta.calculate_id(), vout: 0 }],
            outputs: vec![plain(1_000, alice.hash)],
            witnesses: vec![],
        };
        chain.refused(&[steal.clone()], "only an L2 transaction");
        steal.inputs[0].vout = 1;
        steal.outputs = vec![pool_output(5, [0; 32])];
        chain.refused(&[steal], "outside the rules");
        chain.refused(&[refund(&a, &op(&ta, 0), 1_000_000, &alice).build()], "can still be swept");

        // A batch opens accounts 1 and 2.
        let mut tree = rollup_genesis(&h, 30, operator.hash, root_of(9)).unwrap();
        let opening = |index, amount, auth_root, owner: &Key| Opening { index, amount, auth_root, owner: owner.hash };
        let list = [opening(1, 1_000_000, signer.root(), &alice), opening(2, 2_000_000, root_of(7), &bob)];
        let seg = prove_openings(&mut tree, &h, &list, &payouts(&[]));
        let tickets = [(&a, op(&ta, 0)), (&b, op(&tb, 0))];
        let mut open = batch(&chain, &tickets, vec![seg], None, vec![]);
        let fee = chain.coin(&operator);
        open.inputs.push((fee, Some(operator.clone())));
        chain.refused(&[edit(&open, |d| d.rest.push(plain(9, thief.hash)))], "does not verify");
        chain.refused(&[edit(&open, |d| d.inputs[0].0 = d.inputs[3].0.clone())], "Double spend");
        chain.refused(&[edit(&open, |d| d.inputs.swap(0, 3))], "does not spend the pool");
        chain.refused(&[edit(&open, |d| d.inputs.swap(1, 2))], "does not spend the ticket shown");
        chain.refused(&[edit(&open, |d| d.inputs[3].1 = None)], "signature");
        chain.refused(&[edit(&open, |d| d.inputs[0].1 = Some(thief.clone()))], "must be empty");
        chain.refused(&[edit_batch(&open, |b| b.old_root = [0; 32])], "committed root");
        chain.refused(&[edit_batch(&open, |b| b.tickets.truncate(1))], "do not match");
        chain.refused(&[edit_batch(&open, |b| b.tickets.push(b.tickets[0]))], "does not spend the ticket shown");
        type Change = fn(&mut Record);
        let changes: [(Change, &str); 5] = [
            (|r| r.index += 1, "next account"),
            (|r| r.index = 0, "next account"),
            (|r| r.amount += 1, "do not match"),
            (|r| r.opened.as_mut().unwrap().1[0] ^= 1, "do not match"),
            (|r| r.opened.as_mut().unwrap().0 = root_of(8), "do not match"),
        ];
        for (change, reason) in changes {
            let bad = edit_batch(&open, |b| {
                let Step::Updates { records, .. } = &mut b.segments[0].step else { unreachable!() };
                change(&mut records[0]);
            });
            chain.refused(&[bad], reason);
        }
        chain.refused(&[edit(&open, |d| if let First::Pool { value, .. } = &mut d.first { *value -= 1 })], "not what the rules require");
        chain.refused(&[edit(&open, |d| if let First::Pool { batch_no, .. } = &mut d.first { *batch_no += 1 })], "not what the rules require");
        chain.refused(&[edit(&open, |d| d.envelope.log_height = 7)], "no proof height");
        chain.refused_at(now + 51, &[open.build()], "expired");
        // The same state again, for a request made from it later.
        let mut opened = StateTree::new(&h, 30);
        (0..3).for_each(|i| opened.set(&h, i, tree.account(i)));
        assert!(opened.root() == tree.root());
        chain.mine(&[open.build()]);
        assert_eq!((chain.meta().next_index, chain.pool_value()), (3, 3_000_000));
        chain.refused(&[open.build()], "non-existent");

        // Bob forces his way out, and Alice deposits more and pays Bob.
        let f = force(&mut chain, &tree, 2, &bob);
        let edit_force = |change: &dyn Fn(&mut Force)| {
            edit(&f, |d| {
                let mut force = Force::from_payload(&d.envelope.payload).unwrap();
                change(&mut force);
                d.envelope.payload = force.to_payload();
            })
        };
        chain.refused(&[edit_force(&|f| f.root = [0; 32])], "not recent");
        chain.refused(&[edit_force(&|f| f.record.balance = 0)], "empty account");
        chain.refused(&[edit_force(&|f| f.record.balance += 1)], "does not verify");
        chain.refused(&[edit_force(&|f| f.record.owner = [0; 32])], "not signed by");
        chain.refused(&[edit_force(&|f| f.refund_pkh = [0; 32])], "not what the rules require");
        chain.refused(&[edit(&f, |d| if let First::Ticket { value, .. } = &mut d.first { *value -= 1 })], "not what the rules require");
        chain.refused(&[edit(&f, |d| d.inputs[0].1 = Some(thief.clone()))], "not signed by");
        let foreign = chain.coin(&thief);
        chain.refused(&[edit(&f, |d| d.inputs[0] = (foreign, Some(thief.clone())))], "not signed by");
        chain.refused(&[edit(&f, |d| d.envelope.log_height = 7)], "does not verify");
        let tf = f.build();
        let now = chain.height + 1;
        let more = deposit(&mut chain, &alice, Destination::Existing { index: 1 }, 40_000, now + 50);
        let tm = more.build();
        chain.mine(&[tf.clone(), tm.clone()]);
        assert_eq!(chain.meta().force[&2].deadline, chain.height + FORCE_WINDOW);
        let twice = force(&mut chain, &tree, 2, &bob);
        chain.refused(&[twice.build()], "already has an open forced exit");
        chain.refused(&[refund(&f, &op(&tf, 0), FORCE_BOND, &bob).build()], "can still be answered");

        // One batch does it all. Bob gets what he had, the 10,000 on top and his
        // bond, and the operator takes the fee.
        let rest = vec![
            plain(2_010_000, bob.hash),
            plain(FORCE_BOND, bob.hash),
            plain(60, operator.hash),
        ];
        let p = payouts(&rest);
        let transfer = Transfer { sender_id: 1, recipient_id: 2, amount: 10_000, fee: 60, nonce: 0 };
        let segments = vec![
            prove_deposits(&mut tree, &h, &[(1, 40_000)], &p),
            prove_transfers(&mut tree, &h, &[(&signer, transfer)], &p),
            prove_live_exits(&mut tree, &h, &[2], &p),
        ];
        let tickets = [(&f, op(&tf, 0)), (&more, op(&tm, 0))];
        let all = batch(&chain, &tickets, segments, None, rest);
        chain.refused(&[edit(&all, |d| d.rest[0].public_key_hash = thief.hash)], "payouts are missing");
        chain.refused(&[edit(&all, |d| d.rest[1].public_key_hash = thief.hash)], "payouts are missing");
        chain.refused(&[edit(&all, |d| d.rest.truncate(1))], "payouts are missing");
        chain.refused(&[edit(&all, |d| d.rest[2].public_key_hash = thief.hash)], "does not verify");
        chain.refused(&[edit(&all, |d| d.rest[2].value += 1)], "exceed inputs");
        chain.refused(&[edit_batch(&all, |b| {
            let Step::Transfers { list, .. } = &mut b.segments[1].step else { unreachable!() };
            list[0].fee = 4_000_000;
        })], "cannot cover");
        // The list is what anyone rebuilds the state from, so it has to be true.
        let edit_transfer = |change: &dyn Fn(&mut crate::l2::proof::Entry)| {
            edit_batch(&all, |b| {
                let Step::Transfers { list, .. } = &mut b.segments[1].step else { unreachable!() };
                change(&mut list[0]);
            })
        };
        chain.refused(&[edit_transfer(&|e| e.recipient = 0)], "does not verify");
        chain.refused(&[edit_transfer(&|e| e.amount += 1)], "does not verify");
        chain.refused(&[edit_transfer(&|e| e.recipient = 3)], "an account that does not exist");
        chain.refused(&[edit_transfer(&|e| e.sender = 3)], "an account that does not exist");
        chain.refused(&[edit_batch(&all, |b| {
            let Step::Updates { records, .. } = &mut b.segments[2].step else { unreachable!() };
            records[0].old_counter = 1;
        })], "another counter");
        chain.refused(&[edit_batch(&all, |b| {
            let Step::Updates { records, .. } = &mut b.segments[0].step else { unreachable!() };
            records[0].index = 3;
        })], "credits an account that does not exist");
        // Dropping the exit leaves the request open, and an exit needs one.
        chain.refused(&[edit_batch(&all, |b| drop(b.segments.pop()))], "do not match");
        chain.refused(&[edit(&edit_batch_draft(&all, |b| b.tickets = b.tickets.split_off(1)), |d| drop(d.inputs.remove(1)))], "do not match");
        // A credit without a ticket would be money from nothing.
        chain.refused(&[edit(&edit_batch_draft(&all, |b| b.tickets.truncate(1)), |d| drop(d.inputs.pop()))], "do not match");
        // Nor may another kind pick up a ticket on the side.
        let greedy = deposit(&mut chain, &thief, Destination::Existing { index: 1 }, 700, now + 50);
        chain.refused(&[edit(&greedy, |d| d.inputs.push((op(&tm, 0), Some(thief.clone()))))], "no claim to");
        chain.mine(&[all.build()]);
        assert_eq!(chain.pool_value(), 3_000_000 + 40_000 - 2_010_000 - 60);
        assert!(chain.meta().force.is_empty());

        // Bob files again from a root where he still had money. The request is
        // admitted and stale, and his bond is the batch's.
        let stale = force(&mut chain, &opened, 2, &bob);
        let ts = stale.build();
        chain.mine(&[ts.clone()]);
        let evidence = |index: u32| {
            let (records, log_height, proof) = prove_exits(&tree, &[index]);
            Some(Moved { log_height: log_height as u8, records, proof })
        };
        let take = vec![plain(FORCE_BOND - 1_000, operator.hash)];
        let ticket = [(&stale, op(&ts, 0))];
        let answer = batch(&chain, &ticket, vec![], evidence(2), take);
        chain.refused(&[batch(&chain, &ticket, vec![], evidence(1), vec![]).build()], "is not stale");
        chain.refused(&[edit_batch(&answer, |b| b.moved.as_mut().unwrap().records[0].counter = 0)], "is not stale");
        chain.refused(&[edit_batch(&answer, |b| b.moved.as_mut().unwrap().records[0].counter += 1)], "does not verify");
        chain.refused(&[edit(&edit_batch_draft(&answer, |b| b.tickets.clear()), |d| {
            d.inputs.pop();
            d.rest.clear();
        })], "do not match");
        chain.mine(&[answer.build()]);
        assert_eq!(chain.meta().batch_no, 3);

        // Alice is ignored until the L2 freezes. Then she leaves on her own.
        let last = force(&mut chain, &tree, 1, &alice);
        let now = chain.height + 1;
        let late = deposit(&mut chain, &bob, Destination::Existing { index: 1 }, 5_000, now + DEPOSIT_EXPIRY);
        let short = deposit(&mut chain, &bob, Destination::Existing { index: 1 }, 6_000, now + 3);
        let (tl, td, tx) = (last.build(), late.build(), short.build());
        chain.mine(&[tl.clone(), td.clone(), tx.clone()]);
        let deadline = chain.height + FORCE_WINDOW;

        let (records, log_height, proof) = prove_exits(&tree, &[1]);
        let balance = records[0].balance;
        assert_eq!(balance, 1_000_000 + 40_000 - 10_060);
        let exodus = Exodus { root: digest_to_bytes(&tree.root()), records, proof };
        let fee = chain.coin(&alice);
        let leave = Draft {
            inputs: vec![(chain.meta().pool.clone(), None), (fee, Some(alice.clone()))],
            first: First::Pool {
                value: chain.pool_value() - balance,
                root: exodus.root,
                batch_no: 3,
                frozen: true,
            },
            rest: vec![plain(balance, alice.hash), plain(COIN - 1_000, alice.hash)],
            envelope: envelope(Kind::Exodus, log_height as u8, exodus.to_payload()),
        };
        assert_eq!(chain.pool_value(), balance, "the pool holds what the accounts do");
        let back = refund(&short, &op(&tx, 0), 6_000, &bob);
        chain.refused_at(now + 3, &[back.build()], "can still be swept");
        chain.refused_at(now + 4, &[edit(&back, |d| d.inputs[0].1 = Some(thief.clone()))], "signature");
        chain.refused_at(now + 4, &[edit(&back, |d| d.envelope.payload[90] ^= 1)], "does not spend the ticket shown");
        let extra = chain.coin(&bob);
        chain.refused_at(now + 4, &[edit(&back, |d| d.inputs.push((extra, Some(bob.clone()))))], "one ticket and nothing else");
        chain.refused_at(now + 4, &[edit(&back, |d| d.rest[0].public_key_hash = super::super::POOL_PKH)], "outside the rules");
        chain.mine_at(now + 4, &[back.build()]);
        chain.refused_at(deadline, &[leave.build()], "not frozen");
        chain.refused_at(deadline + 1, &[deposit(&mut Chain::new(), &bob, Destination::Existing { index: 1 }, 5_000, deadline + 9).build()], "frozen");

        let edit_exodus = |change: &dyn Fn(&mut Exodus)| {
            edit(&leave, |d| {
                let mut e = Exodus::from_payload(&d.envelope.payload).unwrap();
                change(&mut e);
                d.envelope.payload = e.to_payload();
            })
        };
        let after = deadline + 1;
        chain.refused_at(after, &[edit_exodus(&|e| e.root = [0; 32])], "did not freeze at");
        chain.refused_at(after, &[edit_exodus(&|e| e.records[0].balance = 0)], "empty account");
        chain.refused_at(after, &[edit_exodus(&|e| e.records[0].balance += 1)], "cannot cover");
        chain.refused_at(after, &[edit(&leave, |d| d.rest[0].public_key_hash = thief.hash)], "payouts are missing");
        chain.refused_at(after, &[edit(&leave, |d| d.rest.push(plain(1, thief.hash)))], "one change output");
        chain.refused_at(after, &[edit(&leave, |d| if let First::Pool { frozen, .. } = &mut d.first { *frozen = false })], "not what the rules require");
        let bond = refund(&last, &op(&tl, 0), FORCE_BOND, &alice);
        let deposit_back = refund(&late, &op(&td, 0), 5_000, &bob);
        chain.mine_at(after, &[leave.build(), bond.build(), deposit_back.build()]);
        assert_eq!((chain.pool_value(), chain.meta().frozen_at), (0, Some(after)));
        assert!(chain.state.l2.is_claimed(1) && !chain.state.l2.is_claimed(2));
        let pool = chain.meta().pool.clone();
        chain.refused(&[edit(&leave, |d| {
            d.inputs[0].0 = pool;
            d.inputs.pop();
        })], "already paid");

        // No custody output is left but the empty pool.
        let held: Vec<_> = chain.state.unspent_outputs.values().filter(|r| is_custody(&r.output)).collect();
        assert_eq!(held.len(), 1);

        // Every block comes undone to exactly what was there.
        while let Some((undo, ledger, l2)) = chain.undo.pop() {
            chain.state.disconnect_block(&undo).unwrap();
            // Coins the test made later were never part of a block.
            let made = |l: &Ledger| -> Ledger { l.iter().filter(|(k, _)| k.1 != 7).map(|(k, v)| (*k, *v)).collect() };
            assert!(made(&chain.ledger()) == made(&ledger));
            assert!(chain.state.l2 == l2);
        }
        assert!(chain.state.l2.meta.is_none());
    }

    fn edit_batch_draft(draft: &Draft, change: impl FnOnce(&mut Batch)) -> Draft {
        let mut draft = draft.clone();
        let mut batch = Batch::from_payload(&draft.envelope.payload).unwrap();
        change(&mut batch);
        draft.envelope.payload = batch.to_payload();
        draft
    }

    /// Before the activation height, a custody output is an output like any
    /// other that nobody can spend. After it, one from before is still not a
    /// ticket.
    #[test]
    fn outputs_from_before_the_activation_are_not_tickets() {
        let alice = key(2);
        let mut chain = Chain::new();
        let operator = key(1);
        let fake = deposit(&mut chain, &alice, Destination::Existing { index: 0 }, 5_000, START);
        let tx = fake.build();
        chain.mine_at(START - 1, &[tx.clone()]);
        let g = genesis(&mut chain, &operator);
        chain.mine(&[g.build()]);
        chain.refused_at(START + 9, &[refund(&fake, &op(&tx, 0), 5_000, &alice).build()], "before the activation");
    }

    #[test]
    fn a_coinbase_cannot_create_custody() {
        let mut state = UtxoState::new();
        let coinbase = Transaction {
            inputs: vec![TxIn { previous_output_hash: [0; 32], vout: START as u32 }],
            outputs: vec![TxOut {
                recovery: Some(RecoveryInfo { recovery_hash: [0; 32], recovery_delay: 0 }),
                ..plain(1, super::super::POOL_PKH)
            }],
            witnesses: vec![],
        };
        let block = Block::new([1; 32], vec![coinbase], crate::consensus::MAX_TARGET, 0);
        assert!(state.process_block_with(&block, START, false, true, u64::MAX).is_ok());
        let mut state = UtxoState::new();
        let error = state.process_block_with(&block, START, false, true, START).err();
        assert_eq!(error, Some("L2: transaction creates a custody output outside the rules."));
    }
}
