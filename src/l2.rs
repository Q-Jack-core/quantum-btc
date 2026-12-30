// src/l2.rs
// The format of L2 transactions on L1: custody outputs, tickets and the
// envelope that carries proofs.
//
// No consensus rule uses this yet. Those that will activate at
// L2_ACTIVATION_HEIGHT, which is not scheduled.

pub mod pool;
pub mod proof;
pub mod rules;
pub mod state;
#[cfg(test)]
pub(crate) mod testkit;

use sha2::{Digest, Sha256};

use crate::transaction::{RecoveryInfo, Transaction, TxOut, TxWitness};

/// Key hash of the output that holds the L2's coins: SHA256("QBTC-L2/v1/pool").
/// No ML-DSA key hashes to it, so only the L2 rules can release it.
pub const POOL_PKH: [u8; 32] = [
    0x77, 0xc0, 0xce, 0x1b, 0x8a, 0x35, 0x35, 0xf7,
    0x24, 0x6a, 0xb2, 0x0b, 0xd6, 0xad, 0x56, 0xf7,
    0x56, 0x24, 0xd9, 0x9e, 0xd9, 0x5b, 0x1d, 0x13,
    0x50, 0xd9, 0xe8, 0xad, 0x39, 0xa9, 0xf7, 0x4b,
];

/// Key hash of deposit and forced-exit tickets: SHA256("QBTC-L2/v1/ticket").
pub const TICKET_PKH: [u8; 32] = [
    0x0c, 0x08, 0xa1, 0xc4, 0x25, 0xeb, 0xb4, 0xfd,
    0x86, 0x6f, 0x1b, 0x93, 0x5a, 0x4d, 0x66, 0x3c,
    0xbb, 0x23, 0xf0, 0xa7, 0x01, 0x5c, 0x13, 0xad,
    0xdd, 0x0f, 0xaf, 0xd1, 0x3e, 0x95, 0x7a, 0x6e,
];

/// Recovery delay of every custody output. The commitment sits in
/// `recovery_hash`, where a recovery key's hash would be, so whoever makes a
/// custody output could put the hash of their own key there and wait. This
/// delay is never reached, and adding a height to it cannot overflow.
pub const RECOVERY_NEVER: u64 = 1 << 62;

/// Accounts in the L2 state tree.
pub const MAX_ACCOUNTS: u32 = 1 << 30;

/// Order of the field the proofs work in. A key tree root is eight elements,
/// and each has to be written in its one canonical form.
const FIELD_ORDER: u32 = (1 << 31) - 1;

const MAGIC: &[u8; 3] = b"QL2";
const VERSION: u8 = 1;
/// Magic, version, kind and log_height.
const HEADER_LEN: usize = 6;

/// What an L2 transaction does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    Genesis = 0,
    Deposit = 1,
    Force = 2,
    Batch = 3,
    Exodus = 4,
    Refund = 5,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Kind::Genesis,
            1 => Kind::Deposit,
            2 => Kind::Force,
            3 => Kind::Batch,
            4 => Kind::Exodus,
            5 => Kind::Refund,
            _ => return None,
        })
    }
}

/// The witness after the last input's, which carries everything the L2 rules
/// need and the transaction core has no room for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub kind: Kind,
    /// Logarithm of the trace height of the proof, where the kind has one.
    pub log_height: u8,
    pub payload: Vec<u8>,
    /// Not used, and empty in every valid transaction.
    pub data: Vec<u8>,
}

impl Envelope {
    pub fn to_witness(&self) -> TxWitness {
        let mut signature = Vec::with_capacity(HEADER_LEN + self.payload.len());
        signature.extend_from_slice(MAGIC);
        signature.extend_from_slice(&[VERSION, self.kind as u8, self.log_height]);
        signature.extend_from_slice(&self.payload);
        TxWitness { signature, public_key: self.data.clone() }
    }

    /// The envelope of a transaction, or None if it is not an L2 transaction.
    ///
    /// An L2 transaction has exactly one witness more than it has inputs, and
    /// that one starts with the magic. Blocks have always tolerated surplus
    /// witnesses, so any other surplus stays what it was: ignored.
    pub fn of(tx: &Transaction) -> Result<Option<Self>, &'static str> {
        if tx.witnesses.len() != tx.inputs.len() + 1 {
            return Ok(None);
        }
        let witness = &tx.witnesses[tx.inputs.len()];
        let bytes = &witness.signature;
        if !bytes.starts_with(MAGIC) {
            return Ok(None);
        }
        if bytes.len() < HEADER_LEN {
            return Err("L2: envelope header is cut short.");
        }
        if bytes[3] != VERSION {
            return Err("L2: unknown envelope version.");
        }
        let kind = Kind::from_byte(bytes[4]).ok_or("L2: unknown transaction kind.")?;
        Ok(Some(Self {
            kind,
            log_height: bytes[5],
            payload: bytes[HEADER_LEN..].to_vec(),
            data: witness.public_key.clone(),
        }))
    }
}

/// Whether the transaction is one for the L2 rules, well formed or not.
pub fn is_l2(tx: &Transaction) -> bool {
    tx.witnesses.len() == tx.inputs.len() + 1
        && tx.witnesses[tx.inputs.len()].signature.starts_with(MAGIC)
}

/// What an L2 transaction claims to do, or None for any other.
pub fn kind(tx: &Transaction) -> Option<Kind> {
    if !is_l2(tx) {
        return None;
    }
    Kind::from_byte(*tx.witnesses[tx.inputs.len()].signature.get(4)?)
}

/// The key that signs a refund, from the ticket it shows.
pub fn refund_key(tx: &Transaction) -> Option<[u8; 32]> {
    if kind(tx)? != Kind::Refund {
        return None;
    }
    match Ticket::from_preimage(&Envelope::of(tx).ok()??.payload).ok()? {
        Ticket::Deposit { refund_pkh, .. } | Ticket::Force { refund_pkh, .. } => Some(refund_pkh),
    }
}

/// Things only one transaction in a block can do, though their inputs differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    Genesis,
    /// The account's one open forced exit.
    Force(u32),
}

/// The slot a transaction takes, read without decoding its proof.
pub fn slot(tx: &Transaction) -> Option<Slot> {
    let kind = kind(tx)?;
    let bytes = &tx.witnesses[tx.inputs.len()].signature;
    match kind {
        Kind::Genesis => Some(Slot::Genesis),
        // The account's index follows the root.
        Kind::Force => {
            let at = HEADER_LEN + 32;
            Some(Slot::Force(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?)))
        }
        _ => None,
    }
}

/// Hash of an envelope witness. The TXID leaves witnesses out, so the custody
/// output a transaction creates commits to this. Otherwise a relay could swap
/// the proof under the same TXID.
pub fn envelope_hash(witness: &TxWitness) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((witness.signature.len() as u64).to_le_bytes());
    h.update(&witness.signature);
    h.update(&witness.public_key);
    h.finalize().into()
}

/// Which account a deposit goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Existing { index: u32 },
    /// The batch that sweeps the ticket opens the next unused index.
    New { owner_pkh: [u8; 32], auth_root: [u32; 8] },
}

/// A ticket's commitment preimage. It is revealed when the ticket is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ticket {
    Deposit { to: Destination, refund_pkh: [u8; 32], expiry_height: u64, env: [u8; 32] },
    Force { index: u32, counter: u32, refund_pkh: [u8; 32], env: [u8; 32] },
}

const DEPOSIT_TAG: &[u8; 8] = b"deposit\0";
const FORCE_TAG: &[u8; 8] = b"force\0\0\0";
/// Tag, destination byte, index, owner, key tree root, refund key, expiry, env.
pub const DEPOSIT_PREIMAGE_LEN: usize = 8 + 1 + 4 + 32 + 32 + 32 + 8 + 32;
/// Tag, index, counter, refund key, env.
pub const FORCE_PREIMAGE_LEN: usize = 8 + 4 + 4 + 32 + 32;

impl Ticket {
    /// Fixed-width and little-endian, so a ticket has exactly one encoding.
    pub fn to_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DEPOSIT_PREIMAGE_LEN);
        match self {
            Ticket::Deposit { to, refund_pkh, expiry_height, env } => {
                out.extend_from_slice(DEPOSIT_TAG);
                match to {
                    Destination::Existing { index } => {
                        out.push(0);
                        out.extend_from_slice(&index.to_le_bytes());
                        out.extend_from_slice(&[0; 64]);
                    }
                    Destination::New { owner_pkh, auth_root } => {
                        out.push(1);
                        out.extend_from_slice(&[0; 4]);
                        out.extend_from_slice(owner_pkh);
                        for element in auth_root {
                            out.extend_from_slice(&element.to_le_bytes());
                        }
                    }
                }
                out.extend_from_slice(refund_pkh);
                out.extend_from_slice(&expiry_height.to_le_bytes());
                out.extend_from_slice(env);
            }
            Ticket::Force { index, counter, refund_pkh, env } => {
                out.extend_from_slice(FORCE_TAG);
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(&counter.to_le_bytes());
                out.extend_from_slice(refund_pkh);
                out.extend_from_slice(env);
            }
        }
        out
    }

    /// Length of the preimage at the start of `bytes`, by its tag.
    fn preimage_len(bytes: &[u8]) -> Result<usize, &'static str> {
        match bytes.get(..8) {
            Some(tag) if tag == DEPOSIT_TAG => Ok(DEPOSIT_PREIMAGE_LEN),
            Some(tag) if tag == FORCE_TAG => Ok(FORCE_PREIMAGE_LEN),
            _ => Err("L2: not a ticket preimage."),
        }
    }

    /// Reads a preimage, accepting only what `to_preimage` writes.
    pub fn from_preimage(bytes: &[u8]) -> Result<Self, &'static str> {
        let ticket = match (bytes.get(..8), bytes.len()) {
            (Some(tag), DEPOSIT_PREIMAGE_LEN) if tag == DEPOSIT_TAG => {
                let to = match bytes[8] {
                    0 => Destination::Existing { index: read_u32(bytes, 9) },
                    1 => Destination::New {
                        owner_pkh: read_hash(bytes, 13),
                        auth_root: core::array::from_fn(|i| read_u32(bytes, 45 + 4 * i)),
                    },
                    _ => return Err("L2: unknown deposit destination."),
                };
                Ticket::Deposit {
                    to,
                    refund_pkh: read_hash(bytes, 77),
                    expiry_height: read_u64(bytes, 109),
                    env: read_hash(bytes, 117),
                }
            }
            (Some(tag), FORCE_PREIMAGE_LEN) if tag == FORCE_TAG => Ticket::Force {
                index: read_u32(bytes, 8),
                counter: read_u32(bytes, 12),
                refund_pkh: read_hash(bytes, 16),
                env: read_hash(bytes, 48),
            },
            _ => return Err("L2: not a ticket preimage."),
        };
        ticket.check()?;
        // Catches the fields a destination does not use, which must be zero.
        if ticket.to_preimage() != bytes {
            return Err("L2: ticket preimage is not canonical.");
        }
        Ok(ticket)
    }

    /// The limits the circuits rely on. A value past the field's order would
    /// stand for a second, smaller one inside a proof.
    pub fn check(&self) -> Result<(), &'static str> {
        match self {
            Ticket::Deposit { to: Destination::Existing { index }, .. } if *index >= MAX_ACCOUNTS => {
                Err("L2: account index out of range.")
            }
            Ticket::Deposit { to: Destination::New { owner_pkh, auth_root }, .. } => {
                if *owner_pkh == [0; 32] {
                    Err("L2: a new account needs an owner.")
                } else if auth_root.iter().any(|e| *e >= FIELD_ORDER) {
                    Err("L2: key tree root is not canonical.")
                } else {
                    Ok(())
                }
            }
            Ticket::Force { index, .. } if *index >= MAX_ACCOUNTS => {
                Err("L2: account index out of range.")
            }
            Ticket::Force { counter, .. } if *counter >= FIELD_ORDER => {
                Err("L2: account counter out of range.")
            }
            _ => Ok(()),
        }
    }

    pub fn commitment(&self) -> [u8; 32] {
        Sha256::digest(self.to_preimage()).into()
    }
}

/// Commitment of the pool output: the state the L2 is at after a batch.
pub fn pool_commitment(root: &[u8; 32], batch_no: u64, frozen: bool, env: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pool\0\0\0\0");
    h.update(root);
    h.update(batch_no.to_le_bytes());
    h.update([frozen as u8]);
    h.update(env);
    h.finalize().into()
}

/// Hash of a batch's payouts, everything after the pool output. Every proof in
/// the batch takes it as a public value, so nobody can rebuild the batch with
/// their own address.
pub fn payouts_hash(outputs: &[TxOut]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"payouts\0");
    h.update(
        bincode::serialize(outputs.get(1..).unwrap_or(&[]))
            .expect("Serialization error: payout outputs"),
    );
    h.finalize().into()
}

/// Whether the output belongs to the L2 rather than to a key.
pub fn is_custody(output: &TxOut) -> bool {
    output.public_key_hash == POOL_PKH || output.public_key_hash == TICKET_PKH
}

pub fn pool_output(value: u64, commitment: [u8; 32]) -> TxOut {
    custody_output(value, POOL_PKH, commitment)
}

pub fn ticket_output(value: u64, ticket: &Ticket) -> TxOut {
    custody_output(value, TICKET_PKH, ticket.commitment())
}

fn custody_output(value: u64, public_key_hash: [u8; 32], commitment: [u8; 32]) -> TxOut {
    TxOut {
        value,
        public_key_hash,
        recovery: Some(RecoveryInfo { recovery_hash: commitment, recovery_delay: RECOVERY_NEVER }),
    }
}

/// The commitment of a custody output, refusing one whose recovery path could
/// ever open.
pub fn custody_commitment(output: &TxOut) -> Result<[u8; 32], &'static str> {
    if !is_custody(output) {
        return Err("L2: not a custody output.");
    }
    match &output.recovery {
        Some(r) if r.recovery_delay == RECOVERY_NEVER => Ok(r.recovery_hash),
        _ => Err("L2: custody output with a usable or missing recovery path."),
    }
}

// The callers have checked the length.
fn read_hash(bytes: &[u8], at: usize) -> [u8; 32] {
    bytes[at..at + 32].try_into().unwrap()
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::transaction::{OutPoint, TxIn};
    use crate::utxo::{UtxoRecord, UtxoState};

    fn deposit(to: Destination) -> Ticket {
        Ticket::Deposit { to, refund_pkh: [5; 32], expiry_height: 40_000, env: [6; 32] }
    }

    fn tickets() -> Vec<Ticket> {
        vec![
            deposit(Destination::Existing { index: 77 }),
            deposit(Destination::New { owner_pkh: [3; 32], auth_root: [1, 2, 3, 4, 5, 6, 7, 8] }),
            Ticket::Force { index: 9, counter: 4, refund_pkh: [5; 32], env: [6; 32] },
        ]
    }

    fn envelope() -> Envelope {
        Envelope { kind: Kind::Batch, log_height: 16, payload: vec![1, 2, 3], data: vec![9, 9] }
    }

    fn tx(inputs: usize, witnesses: Vec<TxWitness>) -> Transaction {
        let input = TxIn { previous_output_hash: [1; 32], vout: 0 };
        Transaction { inputs: vec![input; inputs], outputs: vec![], witnesses }
    }

    fn plain() -> TxWitness {
        TxWitness { signature: vec![7; 8], public_key: vec![8; 8] }
    }

    #[test]
    fn custody_keys_are_the_hashes_they_claim() {
        assert_eq!(POOL_PKH, <[u8; 32]>::from(Sha256::digest(b"QBTC-L2/v1/pool")));
        assert_eq!(TICKET_PKH, <[u8; 32]>::from(Sha256::digest(b"QBTC-L2/v1/ticket")));
    }

    #[test]
    fn an_envelope_survives_the_round_trip() {
        for kind in 0..6 {
            let e = Envelope { kind: Kind::from_byte(kind).unwrap(), ..envelope() };
            assert_eq!(e.kind as u8, kind);
            assert_eq!(Envelope::of(&tx(1, vec![plain(), e.to_witness()])), Ok(Some(e)));
        }
        let empty = Envelope { payload: vec![], data: vec![], ..envelope() };
        assert_eq!(Envelope::of(&tx(1, vec![plain(), empty.to_witness()])), Ok(Some(empty)));
    }

    #[test]
    fn only_one_trailing_witness_makes_an_l2_transaction() {
        let e = envelope().to_witness();
        for (inputs, witnesses) in [
            (1, vec![e.clone()]),
            (2, vec![plain(), e.clone()]),
            (1, vec![plain(), plain()]),
            (1, vec![plain(), plain(), e.clone()]),
            (1, vec![plain(), e.clone(), e.clone()]),
            (1, vec![e.clone(), plain()]),
            (1, vec![]),
        ] {
            assert_eq!(Envelope::of(&tx(inputs, witnesses)), Ok(None));
        }
    }

    #[test]
    fn a_malformed_envelope_is_an_error_and_not_an_ordinary_transaction() {
        let good = envelope().to_witness();
        for (at, value) in [(3, 0), (3, 2), (4, 6), (4, 255)] {
            let mut w = good.clone();
            w.signature[at] = value;
            assert!(Envelope::of(&tx(1, vec![plain(), w])).is_err(), "byte {at} = {value}");
        }
        for len in 3..HEADER_LEN {
            let mut w = good.clone();
            w.signature.truncate(len);
            assert!(Envelope::of(&tx(1, vec![plain(), w])).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn the_envelope_hash_covers_every_byte_and_the_split() {
        let good = envelope().to_witness();
        let hash = envelope_hash(&good);
        for i in 0..good.signature.len() {
            let mut w = good.clone();
            w.signature[i] ^= 1;
            assert_ne!(envelope_hash(&w), hash);
        }
        for i in 0..good.public_key.len() {
            let mut w = good.clone();
            w.public_key[i] ^= 1;
            assert_ne!(envelope_hash(&w), hash);
        }
        // The same bytes divided differently between the two fields.
        let mut moved = good.clone();
        let last = moved.signature.pop().unwrap();
        moved.public_key.insert(0, last);
        assert_ne!(envelope_hash(&moved), hash);
    }

    #[test]
    fn a_ticket_survives_the_round_trip() {
        for t in tickets() {
            assert_eq!(Ticket::from_preimage(&t.to_preimage()), Ok(t));
        }
        assert_eq!(tickets()[0].to_preimage().len(), DEPOSIT_PREIMAGE_LEN);
        assert_eq!(tickets()[1].to_preimage().len(), DEPOSIT_PREIMAGE_LEN);
        assert_eq!(tickets()[2].to_preimage().len(), FORCE_PREIMAGE_LEN);
    }

    /// Any other bytes are refused or are a different ticket, never the same
    /// ticket written another way.
    #[test]
    fn a_ticket_has_one_encoding() {
        for t in tickets() {
            let good = t.to_preimage();
            for i in 0..good.len() {
                for flip in [1u8, 0x80] {
                    let mut bytes = good.clone();
                    bytes[i] ^= flip;
                    if let Ok(other) = Ticket::from_preimage(&bytes) {
                        assert_ne!(other, t, "byte {i}");
                        assert_ne!(other.commitment(), t.commitment(), "byte {i}");
                    }
                }
            }
            assert!(Ticket::from_preimage(&good[..good.len() - 1]).is_err());
            assert!(Ticket::from_preimage(&[good.clone(), vec![0]].concat()).is_err());
        }
        assert!(Ticket::from_preimage(&[]).is_err());
        // Bytes a destination does not use.
        let mut bytes = tickets()[0].to_preimage();
        bytes[13] = 1;
        assert!(Ticket::from_preimage(&bytes).is_err());
        let mut bytes = tickets()[1].to_preimage();
        bytes[9] = 1;
        assert!(Ticket::from_preimage(&bytes).is_err());
    }

    #[test]
    fn values_the_circuits_cannot_hold_are_refused() {
        let refund_pkh = [5; 32];
        let env = [6; 32];
        let root = |e: u32| [0, 0, 0, 0, 0, 0, 0, e];
        let new = |owner_pkh, auth_root| deposit(Destination::New { owner_pkh, auth_root });
        for (ticket, ok) in [
            (deposit(Destination::Existing { index: MAX_ACCOUNTS - 1 }), true),
            (deposit(Destination::Existing { index: MAX_ACCOUNTS }), false),
            (new([1; 32], root(FIELD_ORDER - 1)), true),
            (new([1; 32], root(FIELD_ORDER)), false),
            (new([0; 32], root(1)), false),
            (Ticket::Force { index: MAX_ACCOUNTS - 1, counter: FIELD_ORDER - 1, refund_pkh, env }, true),
            (Ticket::Force { index: MAX_ACCOUNTS, counter: 0, refund_pkh, env }, false),
            (Ticket::Force { index: 0, counter: FIELD_ORDER, refund_pkh, env }, false),
        ] {
            assert_eq!(ticket.check().is_ok(), ok, "{ticket:?}");
            assert_eq!(Ticket::from_preimage(&ticket.to_preimage()).is_ok(), ok, "{ticket:?}");
        }
    }

    #[test]
    fn the_pool_commitment_covers_every_field() {
        let base = pool_commitment(&[1; 32], 7, false, &[2; 32]);
        assert_ne!(base, pool_commitment(&[3; 32], 7, false, &[2; 32]));
        assert_ne!(base, pool_commitment(&[1; 32], 8, false, &[2; 32]));
        assert_ne!(base, pool_commitment(&[1; 32], 7, true, &[2; 32]));
        assert_ne!(base, pool_commitment(&[1; 32], 7, false, &[4; 32]));
    }

    #[test]
    fn the_payout_hash_covers_everything_but_the_pool_output() {
        let out = |value| TxOut { value, public_key_hash: [1; 32], recovery: None };
        let base = payouts_hash(&[out(1), out(2), out(3)]);
        assert_eq!(base, payouts_hash(&[out(9), out(2), out(3)]));
        assert_ne!(base, payouts_hash(&[out(1), out(3), out(2)]));
        assert_ne!(base, payouts_hash(&[out(1), out(2)]));
        assert_ne!(base, payouts_hash(&[out(1), out(2), out(4)]));
        assert_eq!(payouts_hash(&[]), payouts_hash(&[out(1)]));
    }

    #[test]
    fn a_custody_output_has_to_have_its_recovery_path_closed() {
        let good = ticket_output(5, &tickets()[0]);
        assert_eq!(custody_commitment(&good), Ok(tickets()[0].commitment()));
        assert_eq!(custody_commitment(&pool_output(0, [4; 32])), Ok([4; 32]));
        let mut open = good.clone();
        open.recovery.as_mut().unwrap().recovery_delay = RECOVERY_NEVER - 1;
        assert!(custody_commitment(&open).is_err());
        let mut none = good.clone();
        none.recovery = None;
        assert!(custody_commitment(&none).is_err());
        let mut other = good;
        other.public_key_hash = [1; 32];
        assert!(!is_custody(&other));
        assert!(custody_commitment(&other).is_err());
    }

    /// Today's rules, which know nothing about custody, already keep these
    /// outputs shut. The commitment here is the hash of a real key, the case
    /// where the recovery path would otherwise open.
    #[test]
    fn todays_rules_cannot_spend_a_custody_output_through_recovery() {
        let (public_key, secret) = crate::crypto::ml_dsa::generate_deterministic_keypair(&[7; 32]);
        let height = 10_000_000;
        for (delay, opens) in [(RECOVERY_NEVER, false), (0, true)] {
            let mut output = pool_output(1_000_000, Sha256::digest(&public_key).into());
            output.recovery.as_mut().unwrap().recovery_delay = delay;
            let op = OutPoint { tx_hash: [1; 32], vout: 0 };
            let mut state = UtxoState::new();
            state.unspent_outputs.insert(op, UtxoRecord { output, height: 1, is_coinbase: false });
            let mut spend = tx(1, vec![]);
            spend.outputs = vec![TxOut { value: 900_000, public_key_hash: [2; 32], recovery: None }];
            let signature = crate::crypto::ml_dsa::sign_message(&spend.calculate_id(), &secret);
            spend.witnesses = vec![TxWitness { signature, public_key: public_key.clone() }];
            let coinbase = Transaction {
                inputs: vec![TxIn { previous_output_hash: [0; 32], vout: height as u32 }],
                outputs: vec![TxOut { value: 0, public_key_hash: [3; 32], recovery: None }],
                witnesses: vec![],
            };
            let mut block = Block::genesis();
            block.transactions = vec![coinbase, spend];
            let result = state.process_block(&block, height, true);
            assert_eq!(result.is_ok(), opens, "delay {delay}: {result:?}");
        }
    }
}
