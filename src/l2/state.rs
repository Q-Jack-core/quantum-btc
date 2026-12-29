// src/l2/state.rs
// What L1 remembers about the L2: the committed root, the pool output, open
// forced exits, recent roots, and which accounts left after a freeze.
//
// A block works on a copy (BlockWork) and the result replaces the state only
// if the whole block is valid. What replaced what is an L2Change, which the
// undo log carries, so a reorganisation and the database follow the UTXO set.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::MAX_ACCOUNTS;
use crate::transaction::OutPoint;

/// A forced exit may be proven against a root that was committed at the end of
/// one of this many last blocks.
pub const ROOT_WINDOW: u64 = 288;

/// Blocks a sequencer has to answer a forced exit before the L2 freezes.
pub const FORCE_WINDOW: u64 = 2_016;

/// Bytes in one page of the claimed-account bitmap.
pub const PAGE_BYTES: usize = 4_096;
const PAGE_ACCOUNTS: u32 = PAGE_BYTES as u32 * 8;

/// An unanswered forced exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceRequest {
    /// The ticket output, which answering or refunding it spends.
    pub ticket: OutPoint,
    /// The account's counter in the proven root.
    pub counter: u32,
    pub owner_pkh: [u8; 32],
    /// Last block that may answer it.
    pub deadline: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2Meta {
    pub root: [u8; 32],
    pub batch_no: u64,
    /// The next account to open. Indices are given out in order.
    pub next_index: u32,
    pub pool: OutPoint,
    /// Height of the block the L2 froze in.
    pub frozen_at: Option<u64>,
    /// Open forced exits by account index.
    pub force: BTreeMap<u32, ForceRequest>,
    /// Earlier roots, each with the last block it closed, oldest first. A root
    /// is written here when it is replaced, so an idle L2 writes nothing.
    pub window: VecDeque<([u8; 32], u64)>,
}

type Page = Arc<Vec<u8>>;

/// Values on one side of a change. A page that did not exist is None.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    pub meta: Option<L2Meta>,
    pub pages: Vec<(u32, Option<Page>)>,
}

impl Image {
    pub fn encode(&self) -> Vec<u8> {
        let pages: Vec<(u32, Option<&Vec<u8>>)> =
            self.pages.iter().map(|(n, p)| (*n, p.as_deref())).collect();
        bincode::serialize(&(&self.meta, pages)).expect("Serialization error: L2 undo")
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (meta, pages): (Option<L2Meta>, Vec<(u32, Option<Vec<u8>>)>) =
            bincode::deserialize(bytes).ok()?;
        if pages.iter().any(|(_, p)| p.as_ref().is_some_and(|p| p.len() != PAGE_BYTES)) {
            return None;
        }
        Some(Self { meta, pages: pages.into_iter().map(|(n, p)| (n, p.map(Arc::new))).collect() })
    }
}

/// What a block did to the L2 state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2Change {
    pub before: Image,
    /// None once read back from the database, which keeps only what undoing
    /// the block needs.
    pub after: Option<Image>,
}

/// Cloning copies pointers to the bitmap's pages and not the pages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L2State {
    /// None until the L2 has been started.
    pub meta: Option<L2Meta>,
    claimed: BTreeMap<u32, Page>,
}

impl L2State {
    pub fn is_claimed(&self, index: u32) -> bool {
        self.claimed
            .get(&(index / PAGE_ACCOUNTS))
            .is_some_and(|page| bit(page, index))
    }

    /// Start of a block. The state itself does not change until `apply`.
    ///
    /// A forced exit that ran out freezes the L2 here, before the block's own
    /// transactions, so the block can no longer answer it.
    pub fn begin_block(&self, height: u64) -> BlockWork {
        let mut meta = self.meta.clone();
        if let Some(m) = &mut meta {
            if m.frozen_at.is_none() && m.force.values().any(|f| f.deadline < height) {
                m.frozen_at = Some(height);
            }
        }
        BlockWork {
            height,
            start: self.meta.clone(),
            work: L2State { meta, claimed: self.claimed.clone() },
            touched: BTreeMap::new(),
        }
    }

    /// Take over a block's result.
    pub fn apply(&mut self, change: &L2Change) {
        self.put(change.after.as_ref().expect("an undone block cannot be applied again"));
    }

    /// Return to the state before the block.
    pub fn undo(&mut self, change: &L2Change) {
        self.put(&change.before);
    }

    fn put(&mut self, image: &Image) {
        self.meta = image.meta.clone();
        for (number, page) in &image.pages {
            self.put_page(*number, page.clone());
        }
    }

    pub fn put_page(&mut self, number: u32, page: Option<Page>) {
        match page {
            Some(page) => self.claimed.insert(number, page),
            None => self.claimed.remove(&number),
        };
    }
}

fn bit(page: &[u8], index: u32) -> bool {
    let at = index % PAGE_ACCOUNTS;
    page[at as usize / 8] >> (at % 8) & 1 == 1
}

/// The state as a block's transactions change it.
#[derive(Debug, Clone)]
pub struct BlockWork {
    height: u64,
    start: Option<L2Meta>,
    work: L2State,
    /// Pages this block wrote, as they were before it.
    touched: BTreeMap<u32, Option<Page>>,
}

impl BlockWork {
    pub fn state(&self) -> &L2State {
        &self.work
    }

    pub fn meta(&self) -> Result<&L2Meta, &'static str> {
        self.work.meta.as_ref().ok_or("L2: not started.")
    }

    fn live(&mut self) -> Result<&mut L2Meta, &'static str> {
        let meta = self.work.meta.as_mut().ok_or("L2: not started.")?;
        if meta.frozen_at.is_some() {
            return Err("L2: frozen.");
        }
        Ok(meta)
    }

    fn frozen(&mut self) -> Result<&mut L2Meta, &'static str> {
        let meta = self.work.meta.as_mut().ok_or("L2: not started.")?;
        if meta.frozen_at.is_none() {
            return Err("L2: not frozen.");
        }
        Ok(meta)
    }

    /// Start the L2. There is one per chain.
    pub fn start(&mut self, root: [u8; 32], pool: OutPoint) -> Result<(), &'static str> {
        if self.work.meta.is_some() {
            return Err("L2: already started.");
        }
        self.work.meta = Some(L2Meta {
            root,
            batch_no: 0,
            // Genesis writes account 0.
            next_index: 1,
            pool,
            frozen_at: None,
            force: BTreeMap::new(),
            window: VecDeque::new(),
        });
        Ok(())
    }

    /// A batch moves the root and re-creates the pool output.
    pub fn advance(&mut self, root: [u8; 32], pool: OutPoint) -> Result<(), &'static str> {
        let meta = self.live()?;
        meta.root = root;
        meta.batch_no += 1;
        meta.pool = pool;
        Ok(())
    }

    /// A batch opened the accounts up to `next_index`.
    pub fn open_accounts(&mut self, next_index: u32) -> Result<(), &'static str> {
        self.live()?.next_index = next_index;
        Ok(())
    }

    /// Whether a forced exit may be proven against this root: the committed
    /// one, or one that closed a block within the window.
    pub fn accepts_root(&self, root: &[u8; 32]) -> bool {
        let Some(meta) = &self.work.meta else { return false };
        // The previous block closed on the root this one started with, which
        // reaches the window only when this block is finished.
        meta.root == *root
            || self.start.as_ref().is_some_and(|s| s.root == *root)
            || meta.window.iter().any(|(r, last)| r == root && last + ROOT_WINDOW >= self.height)
    }

    pub fn open_force(
        &mut self,
        index: u32,
        counter: u32,
        owner_pkh: [u8; 32],
        ticket: OutPoint,
    ) -> Result<(), &'static str> {
        let deadline = self.height + FORCE_WINDOW;
        let meta = self.live()?;
        if index >= MAX_ACCOUNTS {
            return Err("L2: account index out of range.");
        }
        if meta.force.contains_key(&index) {
            return Err("L2: the account already has an open forced exit.");
        }
        meta.force.insert(index, ForceRequest { ticket, counter, owner_pkh, deadline });
        Ok(())
    }

    /// Remove an open forced exit, answered by a batch or refunded after a
    /// freeze.
    pub fn close_force(&mut self, index: u32) -> Result<ForceRequest, &'static str> {
        let meta = self.work.meta.as_mut().ok_or("L2: not started.")?;
        meta.force.remove(&index).ok_or("L2: the account has no open forced exit.")
    }

    /// An exit after a freeze re-creates the pool output and leaves the root.
    pub fn replace_pool(&mut self, pool: OutPoint) -> Result<(), &'static str> {
        self.frozen()?.pool = pool;
        Ok(())
    }

    /// Mark an account as paid after a freeze. Each can be paid once.
    pub fn claim(&mut self, index: u32) -> Result<(), &'static str> {
        self.frozen()?;
        if index >= MAX_ACCOUNTS {
            return Err("L2: account index out of range.");
        }
        if self.work.is_claimed(index) {
            return Err("L2: the account was already paid.");
        }
        let number = index / PAGE_ACCOUNTS;
        self.touched.entry(number).or_insert_with(|| self.work.claimed.get(&number).cloned());
        let page = self.work.claimed.entry(number).or_insert_with(|| Arc::new(vec![0; PAGE_BYTES]));
        let at = index % PAGE_ACCOUNTS;
        Arc::make_mut(page)[at as usize / 8] |= 1 << (at % 8);
        Ok(())
    }

    /// End of the block: what it changed, or None if nothing.
    pub fn finish(mut self) -> Option<L2Change> {
        if let (Some(start), Some(meta)) = (&self.start, &mut self.work.meta) {
            if start.root != meta.root {
                meta.window.push_back((start.root, self.height - 1));
                // Those the next block could no longer use.
                while meta.window.front().is_some_and(|(_, last)| last + ROOT_WINDOW <= self.height) {
                    meta.window.pop_front();
                }
            }
        }
        if self.start == self.work.meta && self.touched.is_empty() {
            return None;
        }
        let after = Image {
            meta: self.work.meta,
            pages: self.touched.keys().map(|n| (*n, self.work.claimed.get(n).cloned())).collect(),
        };
        let before = Image { meta: self.start, pages: self.touched.into_iter().collect() };
        Some(L2Change { before, after: Some(after) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(n: u32) -> OutPoint {
        OutPoint { tx_hash: [n as u8; 32], vout: n }
    }

    fn step(state: &mut L2State, height: u64, f: impl FnOnce(&mut BlockWork)) -> Option<L2Change> {
        let mut work = state.begin_block(height);
        f(&mut work);
        let change = work.finish();
        if let Some(c) = &change {
            state.apply(c);
        }
        change
    }

    fn started() -> L2State {
        let mut s = L2State::default();
        step(&mut s, 100, |w| w.start([1; 32], op(1)).unwrap());
        s
    }

    fn frozen() -> L2State {
        let mut s = started();
        step(&mut s, 101, |w| w.open_force(7, 2, [9; 32], op(5)).unwrap());
        step(&mut s, 101 + FORCE_WINDOW + 1, |_| {});
        assert!(s.meta.as_ref().unwrap().frozen_at.is_some());
        s
    }

    #[test]
    fn an_idle_block_changes_nothing() {
        let mut s = L2State::default();
        assert_eq!(step(&mut s, 5, |_| {}), None);
        let mut s = started();
        assert_eq!(step(&mut s, 101, |_| {}), None);
    }

    #[test]
    fn nothing_works_before_the_start_and_it_starts_once() {
        let mut w = L2State::default().begin_block(5);
        assert!(w.advance([2; 32], op(2)).is_err());
        assert!(w.open_force(1, 0, [0; 32], op(2)).is_err());
        assert!(w.close_force(1).is_err());
        assert!(w.claim(1).is_err());
        assert!(w.replace_pool(op(2)).is_err());
        assert!(!w.accepts_root(&[0; 32]));
        w.start([1; 32], op(1)).unwrap();
        assert!(w.start([1; 32], op(1)).is_err());
    }

    #[test]
    fn a_root_stays_usable_for_exactly_the_window() {
        let mut s = started();
        // [1] closes blocks 100 to 109 and is replaced in 110.
        step(&mut s, 110, |w| {
            w.advance([2; 32], op(2)).unwrap();
            assert!(w.accepts_root(&[1; 32]), "it closed the block before");
            w.advance([3; 32], op(3)).unwrap();
            assert!(!w.accepts_root(&[2; 32]), "it never closed a block");
        });
        assert_eq!(s.meta.as_ref().unwrap().batch_no, 2);
        let last = 109 + ROOT_WINDOW;
        assert!(s.begin_block(last).accepts_root(&[1; 32]));
        assert!(!s.begin_block(last + 1).accepts_root(&[1; 32]));
        assert!(!s.begin_block(111).accepts_root(&[2; 32]));
        assert!(s.begin_block(last + 1_000).accepts_root(&[3; 32]));
    }

    #[test]
    fn pruning_the_window_never_drops_a_usable_root() {
        let mut s = started();
        for n in 0..700u64 {
            let height = 101 + n;
            step(&mut s, height, |w| {
                let mut root = [0; 32];
                root[..8].copy_from_slice(&(n + 5).to_le_bytes());
                w.advance(root, op(1)).unwrap();
            });
            let window = &s.meta.as_ref().unwrap().window;
            assert_eq!(window.len() as u64, (n + 1).min(ROOT_WINDOW - 1));
            let next = s.begin_block(height + 1);
            assert!(window.iter().all(|(r, _)| next.accepts_root(r)));
        }
    }

    #[test]
    fn a_forced_exit_freezes_the_l2_after_its_last_block_and_not_before() {
        let mut s = started();
        step(&mut s, 200, |w| w.open_force(7, 2, [9; 32], op(5)).unwrap());
        let last = 200 + FORCE_WINDOW;
        let mut w = s.begin_block(last);
        assert_eq!(w.close_force(7).unwrap().counter, 2);
        w.advance([2; 32], op(2)).unwrap();
        let mut w = s.begin_block(last + 1);
        assert_eq!(w.meta().unwrap().frozen_at, Some(last + 1));
        assert!(w.advance([2; 32], op(2)).is_err());
        assert!(w.open_force(8, 0, [9; 32], op(6)).is_err());
        assert!(w.finish().is_some(), "the freeze itself is a change");
    }

    #[test]
    fn the_first_expiry_freezes_and_the_height_does_not_move() {
        let mut s = started();
        step(&mut s, 200, |w| w.open_force(9, 0, [9; 32], op(5)).unwrap());
        step(&mut s, 300, |w| w.open_force(1, 0, [9; 32], op(6)).unwrap());
        step(&mut s, 201 + FORCE_WINDOW, |_| {});
        step(&mut s, 900 + FORCE_WINDOW, |_| {});
        assert_eq!(s.meta.unwrap().frozen_at, Some(201 + FORCE_WINDOW));
    }

    #[test]
    fn an_account_has_one_open_forced_exit() {
        let mut w = started().begin_block(101);
        w.open_force(7, 2, [9; 32], op(5)).unwrap();
        assert!(w.open_force(7, 3, [9; 32], op(6)).is_err());
        assert!(w.open_force(MAX_ACCOUNTS, 0, [9; 32], op(6)).is_err());
        w.close_force(7).unwrap();
        assert!(w.close_force(7).is_err());
        w.open_force(7, 3, [9; 32], op(6)).unwrap();
    }

    #[test]
    fn an_account_is_paid_once_and_only_after_a_freeze() {
        assert!(started().begin_block(101).claim(1).is_err());
        assert!(started().begin_block(101).replace_pool(op(2)).is_err());
        let mut s = frozen();
        let edges = [0, 7, 8, PAGE_ACCOUNTS - 1, PAGE_ACCOUNTS, MAX_ACCOUNTS - 1];
        step(&mut s, 9_000, |w| {
            for i in edges {
                assert!(!w.state().is_claimed(i));
                w.claim(i).unwrap();
                assert!(w.claim(i).is_err(), "{i} twice in one block");
            }
            assert!(w.claim(MAX_ACCOUNTS).is_err());
            w.replace_pool(op(3)).unwrap();
        });
        let mut w = s.begin_block(9_001);
        for i in edges {
            assert!(w.claim(i).is_err(), "{i} in a later block");
        }
        for i in [1, 6, 9, PAGE_ACCOUNTS - 2, PAGE_ACCOUNTS + 1, MAX_ACCOUNTS - 2] {
            assert!(!s.is_claimed(i), "{i} was never paid");
        }
        assert_eq!(s.meta.unwrap().pool, op(3));
    }

    #[test]
    fn dropping_the_work_leaves_the_state_alone() {
        let s = frozen();
        let copy = s.clone();
        let mut w = s.begin_block(9_000);
        w.claim(3).unwrap();
        w.close_force(7).unwrap();
        drop(w);
        assert_eq!(s, copy);
    }

    #[test]
    fn a_snapshot_shares_pages_until_one_is_written() {
        let mut s = frozen();
        step(&mut s, 9_000, |w| {
            w.claim(0).unwrap();
            w.claim(PAGE_ACCOUNTS).unwrap();
        });
        let snapshot = s.clone();
        step(&mut s, 9_001, |w| w.claim(1).unwrap());
        assert!(!snapshot.is_claimed(1));
        assert!(!Arc::ptr_eq(&s.claimed[&0], &snapshot.claimed[&0]));
        assert!(Arc::ptr_eq(&s.claimed[&1], &snapshot.claimed[&1]));
    }

    #[test]
    fn undoing_every_block_returns_every_earlier_state() {
        let mut s = L2State::default();
        let mut history = vec![];
        let mut run = |s: &mut L2State, height: u64, f: &dyn Fn(&mut BlockWork)| {
            let before = s.clone();
            if let Some(change) = step(s, height, |w| f(w)) {
                // As it comes back from the database.
                let before_image = Image::decode(&change.before.encode()).unwrap();
                assert_eq!(before_image, change.before);
                history.push((before, L2Change { before: before_image, after: None }));
            }
        };
        run(&mut s, 100, &|w| w.start([1; 32], op(1)).unwrap());
        run(&mut s, 101, &|w| w.open_force(7, 1, [9; 32], op(5)).unwrap());
        run(&mut s, 102, &|w| w.advance([2; 32], op(2)).unwrap());
        run(&mut s, 3_000, &|w| w.claim(5).unwrap());
        run(&mut s, 3_001, &|w| w.claim(6).unwrap());
        run(&mut s, 3_002, &|w| {
            w.claim(PAGE_ACCOUNTS * 3).unwrap();
            w.close_force(7).unwrap();
        });
        assert_eq!(history.len(), 6);
        for (before, change) in history.into_iter().rev() {
            s.undo(&change);
            assert_eq!(s, before);
        }
        assert_eq!(s, L2State::default());
    }

    #[test]
    fn a_damaged_undo_record_is_refused() {
        let page = |n| Image { meta: None, pages: vec![(1, Some(Arc::new(vec![0; n])))] };
        assert!(Image::decode(&page(PAGE_BYTES).encode()).is_some());
        assert!(Image::decode(&page(PAGE_BYTES - 1).encode()).is_none());
        assert!(Image::decode(&[1]).is_none());
    }
}
