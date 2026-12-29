// src/l2/proof.rs
// The payloads of the L2 kinds that carry proofs, read from untrusted bytes
// and checked against the verifying keys built into the prover crate.
//
// Reading is strict: one encoding per payload, lengths checked before
// anything is allocated, and nothing left over. What a valid proof allows is
// for the consensus rules to decide. This only says that it is valid.

pub use qbtc_l2_merkle_air::batch::{Segment, Step};
pub use qbtc_l2_merkle_air::multi::{Kind as UpdateKind, Record};
pub use qbtc_l2_merkle_air::verifier::ExitRecord;

use qbtc_l2_merkle_air::batch::verify_batch;
use qbtc_l2_merkle_air::config::Config;
use qbtc_l2_merkle_air::verifier::{
    decode_proof, digest_from_bytes, digest_to_bytes, encode_proof, verify_exits, Proof,
};

/// Proofs one batch may carry, which bounds the work a block can ask for.
pub const MAX_SEGMENTS: usize = 16;

const DEPOSIT: u8 = 0;
const OPENING: u8 = 1;
const TRANSFERS: u8 = 2;
const LIVE_EXIT: u8 = 3;

const SHORT: &str = "L2: proof payload is cut short.";
const BAD_ROOT: &str = "L2: state root is not canonical.";
const BAD_PROOF: &str = "L2: proof is malformed.";
const REFUSED: &str = "L2: proof does not verify.";

/// Index, balance, counter, owner.
const EXIT_RECORD_LEN: usize = 4 + 8 + 4 + 32;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        if len > self.0.len() {
            return Err(SHORT);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        self.take(N)?.try_into().map_err(|_| SHORT)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.array::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    /// `count` entries of `len` bytes each, checked before any is read.
    fn entries(&mut self, len: usize) -> Result<impl Iterator<Item = Reader<'a>>, &'static str> {
        let count = self.u32()? as usize;
        let bytes = self.take(count.checked_mul(len).ok_or(SHORT)?)?;
        Ok(bytes.chunks_exact(len).map(Reader))
    }
    fn proof(&mut self) -> Result<Proof<Config>, &'static str> {
        let len = self.u32()? as usize;
        decode_proof(self.take(len)?).ok_or(BAD_PROOF)
    }
    fn finish(self) -> Result<(), &'static str> {
        if self.0.is_empty() { Ok(()) } else { Err("L2: bytes after the proof payload.") }
    }
}

fn read_exits(r: &mut Reader) -> Result<Vec<ExitRecord>, &'static str> {
    r.entries(EXIT_RECORD_LEN)?.map(|mut r| read_exit(&mut r)).collect()
}

fn read_exit(r: &mut Reader) -> Result<ExitRecord, &'static str> {
    Ok(ExitRecord { index: r.u32()?, balance: r.u64()?, counter: r.u32()?, owner: r.array()? })
}

fn write_exit(out: &mut Vec<u8>, record: &ExitRecord) {
    out.extend_from_slice(&record.index.to_le_bytes());
    out.extend_from_slice(&record.balance.to_le_bytes());
    out.extend_from_slice(&record.counter.to_le_bytes());
    out.extend_from_slice(&record.owner);
}

fn write_exits(out: &mut Vec<u8>, records: &[ExitRecord]) {
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    records.iter().for_each(|r| write_exit(out, r));
}

fn write_proof(out: &mut Vec<u8>, proof: &Proof<Config>) {
    let bytes = encode_proof(proof);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&bytes);
}

/// Ascending and without repeats, so nobody is paid twice by one list.
fn check_sorted(records: &[ExitRecord]) -> Result<(), &'static str> {
    if records.windows(2).all(|w| w[0].index < w[1].index) {
        Ok(())
    } else {
        Err("L2: exit records are not sorted by account.")
    }
}

fn check_exits(
    root: &[u8; 32],
    records: &[ExitRecord],
    log_height: u8,
    proof: &Proof<Config>,
) -> Result<(), &'static str> {
    let root = digest_from_bytes(root).ok_or(BAD_ROOT)?;
    if verify_exits(&root, records, log_height.into(), proof) { Ok(()) } else { Err(REFUSED) }
}

/// Payload of a FORCE: one account as it stands under a recent root.
pub struct Force {
    pub root: [u8; 32],
    pub record: ExitRecord,
    pub refund_pkh: [u8; 32],
    pub proof: Proof<Config>,
}

impl Force {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut out = self.root.to_vec();
        write_exit(&mut out, &self.record);
        out.extend_from_slice(&self.refund_pkh);
        write_proof(&mut out, &self.proof);
        out
    }

    pub fn from_payload(payload: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader(payload);
        let force = Self {
            root: r.array()?,
            record: read_exit(&mut r)?,
            refund_pkh: r.array()?,
            proof: r.proof()?,
        };
        r.finish()?;
        Ok(force)
    }

    /// Whether the account stands as the record says under `self.root`. The
    /// caller decides whether that root is recent enough.
    pub fn verify(&self, log_height: u8) -> Result<(), &'static str> {
        check_exits(&self.root, std::slice::from_ref(&self.record), log_height, &self.proof)
    }
}

/// Payload of an EXODUS: accounts that leave after a freeze.
pub struct Exodus {
    pub records: Vec<ExitRecord>,
    pub proof: Proof<Config>,
}

impl Exodus {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_exits(&mut out, &self.records);
        write_proof(&mut out, &self.proof);
        out
    }

    pub fn from_payload(payload: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader(payload);
        let records = read_exits(&mut r)?;
        check_sorted(&records)?;
        let proof = r.proof()?;
        r.finish()?;
        Ok(Self { records, proof })
    }

    pub fn verify(&self, frozen_root: &[u8; 32], log_height: u8) -> Result<(), &'static str> {
        check_exits(frozen_root, &self.records, log_height, &self.proof)
    }
}

/// Accounts whose counter has moved past an open FORCE ticket's, as they stand
/// under the root the batch ends at. Counters never go back, so that root
/// serves for every one of them.
pub struct Moved {
    pub log_height: u8,
    pub records: Vec<ExitRecord>,
    pub proof: Proof<Config>,
}

/// Payload of a BATCH: a chain of proven steps from the committed root to a new
/// one, and the accounts that show a FORCE ticket to be stale.
///
/// Either may be missing. A ticket can be stale when it is filed, and an L2
/// with nothing else to do still has to answer it.
pub struct Batch {
    pub segments: Vec<Segment>,
    pub moved: Option<Moved>,
}

/// What a valid batch moves. The records are in the segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effects {
    pub new_root: [u8; 32],
    pub deposits: u64,
    pub exits: u64,
    pub fees: u64,
}

impl Batch {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut out = vec![self.segments.len() as u8];
        for seg in &self.segments {
            let (tag, height) = match &seg.step {
                Step::Updates { kind: UpdateKind::Deposit, height, .. } => (DEPOSIT, height),
                Step::Updates { kind: UpdateKind::Opening, height, .. } => (OPENING, height),
                Step::Updates { kind: UpdateKind::LiveExit, height, .. } => (LIVE_EXIT, height),
                Step::Transfers { height, .. } => (TRANSFERS, height),
            };
            out.extend_from_slice(&[tag, height.trailing_zeros() as u8]);
            out.extend_from_slice(&digest_to_bytes(&seg.new_root));
            match &seg.step {
                Step::Transfers { total_fees, .. } => out.extend_from_slice(&total_fees.to_le_bytes()),
                Step::Updates { kind, records, .. } => {
                    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
                    for r in records {
                        out.extend_from_slice(&r.index.to_le_bytes());
                        out.extend_from_slice(&r.amount.to_le_bytes());
                        if *kind == UpdateKind::LiveExit {
                            out.extend_from_slice(&r.old_counter.to_le_bytes());
                        }
                        if let Some((auth_root, owner)) = &r.opened {
                            out.extend_from_slice(&digest_to_bytes(auth_root));
                            out.extend_from_slice(owner);
                        }
                    }
                }
            }
            write_proof(&mut out, &seg.proof);
        }
        if let Some(moved) = &self.moved {
            out.push(moved.log_height);
            write_exits(&mut out, &moved.records);
            write_proof(&mut out, &moved.proof);
        }
        out
    }

    /// Reads a payload whose first step starts at `old_root`.
    pub fn from_payload(payload: &[u8], old_root: &[u8; 32]) -> Result<Self, &'static str> {
        let mut r = Reader(payload);
        let mut at = digest_from_bytes(old_root).ok_or(BAD_ROOT)?;
        let count = r.u8()? as usize;
        if count > MAX_SEGMENTS {
            return Err("L2: too many proofs in a batch.");
        }
        let mut segments = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, log_height) = (r.u8()?, r.u8()?);
            let height = 1usize.checked_shl(log_height.into()).ok_or("L2: no such proof height.")?;
            let new_root = digest_from_bytes(&r.array()?).ok_or(BAD_ROOT)?;
            let step = match tag {
                TRANSFERS => Step::Transfers { height, total_fees: r.u64()? },
                _ => read_updates(&mut r, tag, height)?,
            };
            segments.push(Segment { step, old_root: at, new_root, proof: r.proof()? });
            at = new_root;
        }
        let moved = if r.0.is_empty() {
            None
        } else {
            let log_height = r.u8()?;
            let records = read_exits(&mut r)?;
            check_sorted(&records)?;
            Some(Moved { log_height, records, proof: r.proof()? })
        };
        r.finish()?;
        if segments.is_empty() && moved.is_none() {
            return Err("L2: batch does nothing.");
        }
        Ok(Self { segments, moved })
    }

    /// Checks every proof. `payouts` is the transaction's payouts hash, which
    /// each step was proven for.
    pub fn verify(
        &self,
        old_root: &[u8; 32],
        payouts: &[u8; 32],
    ) -> Result<Effects, &'static str> {
        let start = digest_from_bytes(old_root).ok_or(BAD_ROOT)?;
        let end = self.segments.last().map_or(start, |s| s.new_root);
        let mut effects =
            Effects { new_root: digest_to_bytes(&end), deposits: 0, exits: 0, fees: 0 };
        if !self.segments.is_empty() {
            let sums = verify_batch(start, end, payouts, &self.segments).map_err(|_| REFUSED)?;
            (effects.deposits, effects.exits, effects.fees) = (sums.deposits, sums.exits, sums.fees);
        }
        if let Some(moved) = &self.moved {
            check_exits(&effects.new_root, &moved.records, moved.log_height, &moved.proof)?;
        }
        Ok(effects)
    }
}

fn read_updates(r: &mut Reader, tag: u8, height: usize) -> Result<Step, &'static str> {
    let (kind, len) = match tag {
        DEPOSIT => (UpdateKind::Deposit, 12),
        OPENING => (UpdateKind::Opening, 76),
        LIVE_EXIT => (UpdateKind::LiveExit, 16),
        _ => return Err("L2: unknown step in a batch."),
    };
    let records = r
        .entries(len)?
        .map(|mut r| {
            Ok(Record {
                index: r.u32()?,
                amount: r.u64()?,
                old_counter: if tag == LIVE_EXIT { r.u32()? } else { 0 },
                opened: if tag == OPENING {
                    let auth_root = digest_from_bytes(&r.array()?)
                        .ok_or("L2: key tree root is not canonical.")?;
                    Some((auth_root, r.array()?))
                } else {
                    None
                },
            })
        })
        .collect::<Result<_, &'static str>>()?;
    Ok(Step::Updates { kind, height, records })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qbtc_l2_merkle_air::batch::{prove_deposits, prove_live_exits, prove_openings, Opening};
    use qbtc_l2_merkle_air::qbtc_l2_state::hash::Hasher;
    use qbtc_l2_merkle_air::qbtc_l2_state::state::{Account, StateTree};
    use qbtc_l2_merkle_air::verifier::prove_exits;
    use std::sync::OnceLock;

    const PAYOUTS: [u8; 32] = [0x42; 32];
    const A: u32 = 5;
    const B: u32 = 9;
    const NEW: u32 = 12;

    struct Fixture {
        old_root: [u8; 32],
        batch: Vec<u8>,
        /// The same accounts under the root the batch ends at.
        only_moved: Vec<u8>,
        end: [u8; 32],
        force: Vec<u8>,
        exodus: Vec<u8>,
    }

    fn payload_of(records: Vec<ExitRecord>, log_height: u32, proof: Proof<Config>) -> Vec<u8> {
        let moved = Some(Moved { log_height: log_height as u8, records, proof });
        Batch { segments: vec![], moved }.to_payload()
    }

    /// Proving is slow in a debug build, so every test reads the same proofs.
    fn fixture() -> &'static Fixture {
        static ONCE: OnceLock<Fixture> = OnceLock::new();
        ONCE.get_or_init(|| {
            let h = Hasher::new();
            let mut tree = StateTree::new(&h, 30);
            for (index, balance, leaf_counter) in [(A, 1_000, 0), (B, 3_000, 2)] {
                let auth = digest_from_bytes(&[index as u8; 32]).unwrap();
                let account =
                    Account { balance, leaf_counter, l2_auth_root: auth, l1_owner_pkh: [2; 32] };
                tree.set(&h, index, account);
            }
            let old_root = digest_to_bytes(&tree.root());
            let (records, _, proof) = prove_exits(&tree, &[B]);
            let record = records[0].clone();
            let force = Force { root: old_root, record, refund_pkh: [8; 32], proof }.to_payload();
            let (records, _, proof) = prove_exits(&tree, &[A, B]);
            let exodus = Exodus { records, proof }.to_payload();

            let auth_root = digest_from_bytes(&[3; 32]).unwrap();
            let opening = Opening { index: NEW, amount: 700, auth_root, owner: [4; 32] };
            let segments = vec![
                prove_deposits(&mut tree, &h, &[(A, 50)], &PAYOUTS),
                prove_openings(&mut tree, &h, &[opening], &PAYOUTS),
                prove_live_exits(&mut tree, &h, &[B], &PAYOUTS),
            ];
            let (records, log_height, proof) = prove_exits(&tree, &[B]);
            let only_moved = payload_of(records.clone(), log_height, proof);
            let (_, _, proof) = prove_exits(&tree, &[B]);
            let moved = Some(Moved { log_height: log_height as u8, records, proof });
            Fixture {
                old_root,
                batch: Batch { segments, moved }.to_payload(),
                only_moved,
                end: digest_to_bytes(&tree.root()),
                force,
                exodus,
            }
        })
    }

    #[test]
    fn a_batch_survives_the_round_trip_and_verifies() {
        let f = fixture();
        let batch = Batch::from_payload(&f.batch, &f.old_root).unwrap();
        assert!(batch.to_payload() == f.batch);
        let effects = batch.verify(&f.old_root, &PAYOUTS).unwrap();
        let expected = Effects { new_root: f.end, deposits: 750, exits: 3_000, fees: 0 };
        assert_eq!(effects, expected);
        let moved = &batch.moved.as_ref().unwrap().records[0];
        assert_eq!((moved.index, moved.balance, moved.counter), (B, 0, 3));
        // The payouts are what keeps a copied batch from paying someone else.
        assert_eq!(batch.verify(&f.old_root, &[0x43; 32]), Err(REFUSED));
        assert!(batch.verify(&f.end, &PAYOUTS).is_err());
    }

    #[test]
    fn a_batch_may_only_answer_stale_tickets() {
        let f = fixture();
        let batch = Batch::from_payload(&f.only_moved, &f.end).unwrap();
        let expected = Effects { new_root: f.end, deposits: 0, exits: 0, fees: 0 };
        assert_eq!(batch.verify(&f.end, &PAYOUTS), Ok(expected));
        assert_eq!(batch.verify(&f.old_root, &PAYOUTS), Err(REFUSED));
        assert!(Batch::from_payload(&[0], &f.end).is_err(), "a batch that does nothing");
        assert!(Batch::from_payload(&[], &f.end).is_err());
    }

    #[test]
    fn a_later_proof_in_the_chain_cannot_be_dropped_or_moved() {
        let f = fixture();
        let read = || Batch::from_payload(&f.batch, &f.old_root).unwrap();
        for i in 0..3 {
            let mut batch = read();
            batch.segments.remove(i);
            let payload = batch.to_payload();
            let ok = Batch::from_payload(&payload, &f.old_root)
                .and_then(|b| b.verify(&f.old_root, &PAYOUTS));
            assert!(ok.is_err(), "without step {i}");
        }
        let mut batch = read();
        batch.segments.swap(0, 1);
        let ok = Batch::from_payload(&batch.to_payload(), &f.old_root)
            .and_then(|b| b.verify(&f.old_root, &PAYOUTS));
        assert!(ok.is_err());
        // The bond of a ticket is lost only if the counter shown is the real one.
        let mut batch = read();
        batch.moved.as_mut().unwrap().records[0].counter += 1;
        assert_eq!(batch.verify(&f.old_root, &PAYOUTS), Err(REFUSED));
    }

    #[test]
    fn a_force_proves_one_account_under_the_root_it_names() {
        let f = fixture();
        let force = Force::from_payload(&f.force).unwrap();
        assert!(force.to_payload() == f.force);
        assert_eq!((force.root, force.refund_pkh), (f.old_root, [8; 32]));
        assert_eq!((force.record.balance, force.record.counter), (3_000, 2));
        assert_eq!(force.verify(6), Ok(()));
        for log_height in [0, 5, 7, 16, 17, 63, 64, 255] {
            assert_eq!(force.verify(log_height), Err(REFUSED));
        }
        let mut richer = Force::from_payload(&f.force).unwrap();
        richer.record.balance += 1;
        assert_eq!(richer.verify(6), Err(REFUSED));
        let mut later = Force::from_payload(&f.force).unwrap();
        later.root = f.end;
        assert_eq!(later.verify(6), Err(REFUSED));
        // Every byte is a field's: 0xff in each word is past the field's order.
        later.root = [0xff; 32];
        assert_eq!(later.verify(6), Err(BAD_ROOT));
    }

    #[test]
    fn an_exodus_list_is_sorted_and_without_repeats() {
        let f = fixture();
        let exodus = Exodus::from_payload(&f.exodus).unwrap();
        assert!(exodus.to_payload() == f.exodus);
        assert_eq!(exodus.records.iter().map(|r| r.index).collect::<Vec<_>>(), [A, B]);
        assert_eq!(exodus.verify(&f.old_root, 7), Ok(()));
        assert_eq!(exodus.verify(&f.end, 7), Err(REFUSED));
        for list in [[1, 0], [0, 0], [1, 1]] {
            let records = list.iter().map(|&i| exodus.records[i].clone()).collect();
            let proof = Exodus::from_payload(&f.exodus).unwrap().proof;
            let payload = Exodus { records, proof }.to_payload();
            assert!(Exodus::from_payload(&payload).is_err(), "{list:?}");
        }
    }

    #[test]
    fn lengths_are_checked_before_anything_is_allocated() {
        let f = fixture();
        let huge = u32::MAX.to_le_bytes();
        assert_eq!(Exodus::from_payload(&huge).err(), Some(SHORT));
        let mut batch = vec![1, DEPOSIT, 7];
        batch.extend_from_slice(&[0; 32]);
        batch.extend_from_slice(&huge);
        assert_eq!(Batch::from_payload(&batch, &f.old_root).err(), Some(SHORT));
        assert_eq!(Batch::from_payload(&[16], &f.old_root).err(), Some(SHORT));
        for count in [17, 255] {
            let error = Batch::from_payload(&[count], &f.old_root).err();
            assert_eq!(error, Some("L2: too many proofs in a batch."));
        }
    }

    /// Cut, extend and flip every payload. Nothing may panic, and nothing but
    /// the original may pass.
    #[test]
    fn damaged_payloads_are_refused() {
        let f = fixture();
        let check = |what: &str, good: &[u8], ok: &dyn Fn(&[u8]) -> bool| {
            assert!(ok(good), "{what}");
            let mut longer = good.to_vec();
            longer.push(0);
            assert!(!ok(&longer), "{what} with a byte more");
            for cut in (0..200).chain((200..good.len()).step_by(997)) {
                assert!(!ok(&good[..cut]), "{what} cut at {cut}");
            }
            for at in (0..200).chain((200..good.len()).step_by(4_999)) {
                let mut bad = good.to_vec();
                bad[at] ^= 1 << (at % 8);
                assert!(!ok(&bad), "{what} with byte {at} changed");
            }
        };
        check("batch", &f.batch, &|p| {
            Batch::from_payload(p, &f.old_root)
                .is_ok_and(|b| b.verify(&f.old_root, &PAYOUTS).is_ok())
        });
        // The proof does not cover the refund key. The ticket's commitment does.
        check("force", &f.force, &|p| {
            Force::from_payload(p).is_ok_and(|x| x.refund_pkh == [8; 32] && x.verify(6).is_ok())
        });
        check("exodus", &f.exodus, &|p| {
            Exodus::from_payload(p).is_ok_and(|x| x.verify(&f.old_root, 7).is_ok())
        });
    }
}
