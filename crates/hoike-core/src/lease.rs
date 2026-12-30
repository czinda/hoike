// SPDX-License-Identifier: GPL-3.0-or-later
//! The signer lease: one active signer per CA, and one source of epochs.
//!
//! A lease that only signers check does not stop a signer that was paused
//! past its lease and then resumed. What an edge checks is the epoch: it
//! refuses an epoch below the one it holds, and the same epoch under another
//! manifest. That is a complete fencing check for any number that is unique
//! and increasing across signers — so the lease store hands out the epoch.
//!
//! A signing pass under a lease is:
//!
//! 1. [`LeaseKeeper::issue`] — the epoch, and the digest of the generation it
//!    follows. No lease, no pass.
//! 2. sign and seal the bundle;
//! 3. [`LeaseKeeper::confirm`] — the store records that this holder may
//!    publish this manifest at this epoch. **If it refuses, the bundle is
//!    discarded**: never written, installed or announced.
//!
//! One epoch therefore has at most one confirmed manifest, whichever signers
//! paused, crashed or lost the database in between. See
//! `docs/delivery-plans/C4-signer-lease-design-note.md`.
//!
//! [`LeaseStore`] is the shared row; [`MemoryLease`] is the store used by
//! tests; the SQL stores live in `hoike-sign`. [`LeaseKeeper`] is what a node
//! runs: it acquires and renews, knows from its own clock when the lease can
//! no longer be relied on, and is the only thing signing paths talk to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A monotonic clock: time since some fixed origin. A node's own deadline is
/// measured on one; expiry in a store is measured on the store's.
pub type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// The process's monotonic clock.
pub fn monotonic_clock() -> Clock {
    let origin = std::time::Instant::now();
    Arc::new(move || origin.elapsed())
}

/// The store could not be asked. Nothing is known about the lease, so a
/// caller treats it as not held once its own deadline passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseUnavailable(pub String);

impl std::fmt::Display for LeaseUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the lease store is unavailable: {}", self.0)
    }
}

impl std::error::Error for LeaseUnavailable {}

/// An epoch handed out by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issued {
    pub epoch: u64,
    /// Manifest digest of the last generation the store cleared for
    /// publication in this scope: the one this epoch follows.
    pub follows: Option<[u8; 32]>,
}

/// One scope's row, for status surfaces.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LeaseRow {
    pub holder: String,
    pub term: u64,
    /// Whether the store considers the lease unexpired.
    pub live: bool,
    pub epoch: u64,
    pub confirmed_epoch: u64,
}

/// The shared row. Every method is one atomic compare-and-swap in the store,
/// and expiry is judged by the store's clock alone.
///
/// `scope` is `producer_id:hex(issuer_key_hash)` — the key an edge's
/// anti-rollback mark uses.
pub trait LeaseStore: Send + Sync {
    /// Take the lease, or extend it when `holder` already has it. `Some(term)`
    /// when `holder` holds it afterwards. `term` goes up by one whenever the
    /// holder changes.
    fn acquire(
        &self,
        scope: &str,
        holder: &str,
        ttl: Duration,
    ) -> Result<Option<u64>, LeaseUnavailable>;

    /// The next epoch: one above the last issued and above `floor`. `None`
    /// when `holder` does not hold `term`, or it has expired.
    fn issue(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        floor: u64,
    ) -> Result<Option<Issued>, LeaseUnavailable>;

    /// Clear `digest` for publication at `epoch`. `false` when `holder` does
    /// not hold `term`, it has expired, `epoch` is not the last issued, or
    /// `epoch` has already been cleared for another digest.
    fn confirm(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        epoch: u64,
        digest: &[u8; 32],
    ) -> Result<bool, LeaseUnavailable>;

    /// Give the lease up now. A no-op when `holder` does not hold `term`.
    fn release(&self, scope: &str, holder: &str, term: u64) -> Result<(), LeaseUnavailable>;

    fn peek(&self, scope: &str) -> Result<Option<LeaseRow>, LeaseUnavailable>;
}

/// What an operator should know about a scope's numbering before a node
/// takes its lease, from the store's row and the node's own high-water mark;
/// `None` when the store's counter is at or past the node's mark.
///
/// The store's counter is what keeps a holder above the fleet, and a holder
/// is never issued an epoch at or below its own mark. Neither helps when the
/// counter is behind the fleet — a store that is new, emptied or restored —
/// *and* the node that takes the lease is behind it too: that node repeats
/// epochs the fleet has, and every other node refuses them.
pub fn numbering_note(row: Option<&LeaseRow>, own_mark: Option<u64>) -> Option<String> {
    let counter = row.map_or(0, |row| row.epoch);
    match own_mark {
        Some(mark) if counter < mark => Some(format!(
            "the lease store's counter ({counter}) is behind the epoch this node holds ({mark}): \
             a new or restored store. This node numbers on from its own mark; a signer that is \
             not level with the fleet would repeat epochs the fleet holds — bring every signer \
             level before it can take the lease"
        )),
        None if counter == 0 => Some(
            "nothing has been numbered for this CA and this node holds no generation of it: as \
             holder it starts at epoch 1. If a fleet already serves this CA, every node refuses \
             that — install the current bundle here first (hoike import), or let a signer that \
             is level take the lease first"
                .to_string(),
        ),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
struct MemoryRow {
    holder: String,
    term: u64,
    expires_at: Duration,
    epoch: u64,
    confirmed_epoch: u64,
    confirmed_digest: Option<[u8; 32]>,
}

/// An in-process [`LeaseStore`] with its own clock, for tests and
/// simulations. Cloning shares the rows.
#[derive(Clone)]
pub struct MemoryLease {
    rows: Arc<Mutex<BTreeMap<String, MemoryRow>>>,
    clock: Clock,
    unreachable: Arc<std::sync::atomic::AtomicBool>,
}

impl MemoryLease {
    pub fn new(clock: Clock) -> Self {
        MemoryLease {
            rows: Arc::default(),
            clock,
            unreachable: Arc::default(),
        }
    }

    /// Make every call fail, as a partition from the database would.
    pub fn set_unreachable(&self, unreachable: bool) {
        self.unreachable
            .store(unreachable, std::sync::atomic::Ordering::SeqCst);
    }

    /// Put the epoch counter back, as a restore from an old backup would.
    pub fn rewind_epoch(&self, scope: &str, epoch: u64) {
        if let Some(row) = self.lock().get_mut(scope) {
            row.epoch = epoch;
            row.confirmed_epoch = row.confirmed_epoch.min(epoch);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, MemoryRow>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reach(&self) -> Result<(), LeaseUnavailable> {
        if self.unreachable.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(LeaseUnavailable("unreachable (simulated)".into()));
        }
        Ok(())
    }
}

impl LeaseStore for MemoryLease {
    fn acquire(
        &self,
        scope: &str,
        holder: &str,
        ttl: Duration,
    ) -> Result<Option<u64>, LeaseUnavailable> {
        self.reach()?;
        let now = (self.clock)();
        let mut rows = self.lock();
        let row = rows.entry(scope.to_owned()).or_default();
        if row.holder != holder {
            if row.expires_at > now {
                return Ok(None);
            }
            row.holder = holder.to_owned();
            row.term += 1;
        }
        row.expires_at = now + ttl;
        Ok(Some(row.term))
    }

    fn issue(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        floor: u64,
    ) -> Result<Option<Issued>, LeaseUnavailable> {
        self.reach()?;
        let now = (self.clock)();
        let mut rows = self.lock();
        let Some(row) = rows.get_mut(scope) else {
            return Ok(None);
        };
        if row.holder != holder || row.term != term || row.expires_at <= now {
            return Ok(None);
        }
        row.epoch = row.epoch.max(floor).saturating_add(1);
        Ok(Some(Issued {
            epoch: row.epoch,
            follows: row.confirmed_digest,
        }))
    }

    fn confirm(
        &self,
        scope: &str,
        holder: &str,
        term: u64,
        epoch: u64,
        digest: &[u8; 32],
    ) -> Result<bool, LeaseUnavailable> {
        self.reach()?;
        let now = (self.clock)();
        let mut rows = self.lock();
        let Some(row) = rows.get_mut(scope) else {
            return Ok(false);
        };
        if row.holder != holder || row.term != term || row.expires_at <= now || row.epoch != epoch {
            return Ok(false);
        }
        // One epoch, one cleared bundle.
        if row.confirmed_epoch == epoch && row.confirmed_digest != Some(*digest) {
            return Ok(false);
        }
        row.confirmed_epoch = epoch;
        row.confirmed_digest = Some(*digest);
        Ok(true)
    }

    fn release(&self, scope: &str, holder: &str, term: u64) -> Result<(), LeaseUnavailable> {
        self.reach()?;
        let now = (self.clock)();
        if let Some(row) = self.lock().get_mut(scope) {
            if row.holder == holder && row.term == term {
                row.expires_at = now;
            }
        }
        Ok(())
    }

    fn peek(&self, scope: &str) -> Result<Option<LeaseRow>, LeaseUnavailable> {
        self.reach()?;
        let now = (self.clock)();
        Ok(self.lock().get(scope).map(|row| LeaseRow {
            holder: row.holder.clone(),
            term: row.term,
            live: row.expires_at > now,
            epoch: row.epoch,
            confirmed_epoch: row.confirmed_epoch,
        }))
    }
}

/// Why a signing path was not given what it asked the lease for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseRefusal {
    /// This node does not hold the lease, or can no longer rely on it.
    NotHeld,
    /// The store said no: another node holds the lease, or it expired there.
    Lost,
    Unavailable(String),
}

impl std::fmt::Display for LeaseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeaseRefusal::NotHeld => f.write_str("this node does not hold the signer lease"),
            LeaseRefusal::Lost => f.write_str("the signer lease was lost to another node"),
            LeaseRefusal::Unavailable(why) => {
                write!(f, "the lease store is unavailable: {why}")
            }
        }
    }
}

/// What one round of acquiring and renewing came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// This node holds every scope. `gained`: it did not before this round.
    Held { gained: bool },
    /// Another node holds at least one scope. `lost`: this node held them
    /// before this round.
    NotHeld { lost: bool },
    /// The store could not be reached. `holding`: the lease this node had
    /// can still be relied on, by its own clock.
    Unavailable { holding: bool },
}

#[derive(Debug, Default)]
struct Held {
    terms: BTreeMap<String, u64>,
    /// On this node's clock, measured from before the request that granted
    /// the lease, so it is never later than the store's expiry.
    deadline: Duration,
    /// Scopes with no generation confirmed since this node took them.
    fresh: BTreeSet<String>,
    /// Per scope, the last epoch this node had cleared in this term, and its
    /// manifest digest.
    cleared: BTreeMap<String, ([u8; 32], u64)>,
}

/// A node's hold on the lease for the scopes it signs: all of them or none.
pub struct LeaseKeeper {
    store: Arc<dyn LeaseStore>,
    holder: String,
    ttl: Duration,
    margin: Duration,
    clock: Clock,
    scopes: Vec<String>,
    held: Mutex<Option<Held>>,
    /// A pass found the lease gone (`issue` or `confirm` was refused) and
    /// no renewal has reported it yet.
    lost_unreported: std::sync::atomic::AtomicBool,
    /// Why the store could not be asked, the last time it could not.
    trouble: Mutex<Option<String>>,
    /// Scopes with an epoch issued to this node and not cleared since.
    pending: Mutex<BTreeSet<String>>,
    /// See [`unpublished_epochs`](Self::unpublished_epochs).
    unpublished: std::sync::atomic::AtomicU64,
}

impl LeaseKeeper {
    /// `margin` is how long before its own deadline this node stops relying
    /// on the lease; it must be shorter than `ttl`.
    pub fn new(
        store: Arc<dyn LeaseStore>,
        holder: String,
        mut scopes: Vec<String>,
        ttl: Duration,
        margin: Duration,
        clock: Clock,
    ) -> Self {
        // One order for every node, so that two nodes competing for several
        // scopes collide on the first one.
        scopes.sort();
        scopes.dedup();
        LeaseKeeper {
            store,
            holder,
            ttl,
            margin: margin.min(ttl),
            clock,
            scopes,
            held: Mutex::new(None),
            lost_unreported: std::sync::atomic::AtomicBool::new(false),
            trouble: Mutex::new(None),
            pending: Mutex::new(BTreeSet::new()),
            unpublished: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn holder(&self) -> &str {
        &self.holder
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Why the last renewal could not reach the store; `None` once one has.
    pub fn last_error(&self) -> Option<String> {
        self.trouble
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn note(&self, trouble: Option<String>) {
        *self.trouble.lock().unwrap_or_else(|e| e.into_inner()) = trouble;
    }

    /// How often [`Self::tick`] should run.
    pub fn renew_every(&self) -> Duration {
        self.ttl / 3
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reliable(&self, held: &Held) -> bool {
        (self.clock)() + self.margin < held.deadline
    }

    /// Whether this node may sign: it holds every scope and its own clock
    /// says the lease has not come within the margin of expiring.
    pub fn holds(&self) -> bool {
        self.lock().as_ref().is_some_and(|held| self.reliable(held))
    }

    /// The term this node holds `scope` under.
    pub fn term(&self, scope: &str) -> Option<u64> {
        let held = self.lock();
        let held = held.as_ref().filter(|held| self.reliable(held))?;
        held.terms.get(scope).copied()
    }

    /// Whether nothing has been confirmed for `scope` since this node took
    /// it. The first generation of a new holder is a whole one.
    pub fn is_fresh(&self, scope: &str) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|held| held.fresh.contains(scope))
    }

    /// Whether a generation of `scope` at `epoch`, seen in another node's
    /// hands, is one the lease accounts for — so not the work of a signer
    /// outside it.
    ///
    /// Every epoch of a scope comes from the one counter, and what this node
    /// is issued is above all that was issued before. So until this node has
    /// had a generation cleared since it took the scope, whatever is out
    /// there is the last holder's: a new holder need not have been given it,
    /// and a holder cleared just before it lost the lease publishes late.
    /// After that, an epoch below the one this node last had cleared is
    /// older than its own, and that epoch itself is its own if the manifest
    /// is. An epoch above it, or that epoch under another manifest, is not
    /// accounted for.
    ///
    /// `false` when this node does not hold `scope`.
    pub fn accounts_for(&self, scope: &str, epoch: u64, digest: &[u8; 32]) -> bool {
        let held = self.lock();
        let Some(held) = held.as_ref().filter(|held| held.terms.contains_key(scope)) else {
            return false;
        };
        match held.cleared.get(scope) {
            Some((cleared, at)) => epoch < *at || (epoch == *at && digest == cleared),
            None => held.fresh.contains(scope),
        }
    }

    /// Acquire every scope, or extend them. Run on an interval.
    pub fn tick(&self) -> Tick {
        use std::sync::atomic::Ordering;
        let started = (self.clock)();
        let was = self.holds();
        let mut terms = BTreeMap::new();
        for scope in &self.scopes {
            match self.store.acquire(scope, &self.holder, self.ttl) {
                Ok(Some(term)) => {
                    terms.insert(scope.clone(), term);
                }
                Ok(None) => {
                    // All or nothing: hand back what this round took, so the
                    // node that holds the rest can have these too.
                    for (scope, term) in &terms {
                        let _ = self.store.release(scope, &self.holder, *term);
                    }
                    *self.lock() = None;
                    self.note(None);
                    // Lost here, or by a pass since the last round.
                    let lost = self.lost_unreported.swap(false, Ordering::SeqCst) || was;
                    return Tick::NotHeld { lost };
                }
                Err(e) => {
                    self.note(Some(e.0));
                    // What was granted before stands until its deadline.
                    return Tick::Unavailable {
                        holding: self.holds(),
                    };
                }
            }
        }
        self.note(None);
        // Held again: what a pass lost in between is this round's `gained`.
        self.lost_unreported.store(false, Ordering::SeqCst);
        let mut held = self.lock();
        let fresh = match held.as_ref() {
            Some(prior) => terms
                .iter()
                .filter(|(scope, term)| {
                    prior.terms.get(*scope) != Some(*term) || prior.fresh.contains(*scope)
                })
                .map(|(scope, _)| scope.clone())
                .collect(),
            None => terms.keys().cloned().collect(),
        };
        let cleared = held
            .as_ref()
            .map(|prior| {
                prior
                    .cleared
                    .iter()
                    .filter(|(scope, _)| prior.terms.get(*scope) == terms.get(*scope))
                    .map(|(scope, cleared)| (scope.clone(), *cleared))
                    .collect()
            })
            .unwrap_or_default();
        *held = Some(Held {
            terms,
            deadline: started + self.ttl,
            fresh,
            cleared,
        });
        Tick::Held { gained: !was }
    }

    /// The epoch for a pass over `scope`, above `floor` (the caller's own
    /// high-water mark).
    pub fn issue(&self, scope: &str, floor: u64) -> Result<Issued, LeaseRefusal> {
        let term = self.term(scope).ok_or(LeaseRefusal::NotHeld)?;
        match self.store.issue(scope, &self.holder, term, floor) {
            Ok(Some(issued)) => {
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if !pending.insert(scope.to_owned()) {
                    // The epoch before this one was never cleared.
                    self.unpublished
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(issued)
            }
            Ok(None) => {
                self.lost_now();
                Err(LeaseRefusal::Lost)
            }
            Err(e) => Err(LeaseRefusal::Unavailable(e.0)),
        }
    }

    /// Clear a sealed bundle for publication. Anything but `Ok` means the
    /// bundle must be discarded.
    pub fn confirm(&self, scope: &str, epoch: u64, digest: &[u8; 32]) -> Result<(), LeaseRefusal> {
        let term = self.term(scope).ok_or(LeaseRefusal::NotHeld)?;
        match self.store.confirm(scope, &self.holder, term, epoch, digest) {
            Ok(true) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(scope);
                if let Some(held) = self.lock().as_mut() {
                    held.fresh.remove(scope);
                    held.cleared.insert(scope.to_owned(), (*digest, epoch));
                }
                Ok(())
            }
            Ok(false) => {
                self.lost_now();
                Err(LeaseRefusal::Lost)
            }
            Err(e) => Err(LeaseRefusal::Unavailable(e.0)),
        }
    }

    /// How many epochs this node was issued and then asked for the next
    /// one without having the first cleared: passes that signed, or began
    /// to, and published nothing. Each is a gap in the CA's numbering. One
    /// now and then is a pass that failed; a steady rate is a signer that
    /// cannot publish, using up the distance an edge lets an epoch jump
    /// (`MAX_EPOCH_JUMP`) while the fleet stays on its last generation.
    /// Since this process started.
    pub fn unpublished_epochs(&self) -> u64 {
        self.unpublished.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The store refused a pass: the lease is gone, and the next renewal
    /// says so.
    fn lost_now(&self) {
        if self.lock().take().is_some() {
            self.lost_unreported
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Give every scope up, for a planned handover. Returns whether this
    /// node held the lease. A store that could not be told still has the
    /// lease as live until it expires; [`last_error`](Self::last_error) then
    /// says why, and is `None` after a release every scope's row heard.
    pub fn release(&self) -> bool {
        let Some(held) = self.lock().take() else {
            return false;
        };
        let mut trouble = None;
        for (scope, term) in &held.terms {
            if let Err(e) = self.store.release(scope, &self.holder, *term) {
                trouble.get_or_insert(e.0);
            }
        }
        self.note(trouble);
        true
    }

    /// Each scope's row as the store has it.
    pub fn rows(&self) -> Vec<(String, Result<Option<LeaseRow>, LeaseUnavailable>)> {
        self.scopes
            .iter()
            .map(|scope| (scope.clone(), self.store.peek(scope)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TTL: Duration = Duration::from_secs(60);
    const MARGIN: Duration = Duration::from_secs(15);
    const SCOPE: &str = "hoike-combined:aa";

    /// A clock the test moves by hand.
    #[derive(Clone, Default)]
    struct Hand(Arc<AtomicU64>);

    impl Hand {
        fn clock(&self) -> Clock {
            let at = self.0.clone();
            Arc::new(move || Duration::from_secs(at.load(Ordering::SeqCst)))
        }
        fn advance(&self, secs: u64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
    }

    fn keeper(store: &MemoryLease, name: &str, clock: &Hand) -> LeaseKeeper {
        LeaseKeeper::new(
            Arc::new(store.clone()),
            name.into(),
            vec![SCOPE.into()],
            TTL,
            MARGIN,
            clock.clock(),
        )
    }

    #[test]
    fn one_holder_at_a_time_and_the_term_counts_changes_of_holder() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let (a, b) = (keeper(&store, "a", &time), keeper(&store, "b", &time));

        assert_eq!(a.tick(), Tick::Held { gained: true });
        assert_eq!(b.tick(), Tick::NotHeld { lost: false });
        assert!(a.holds() && !b.holds());
        assert_eq!(a.term(SCOPE), Some(1));

        // Renewing keeps the term; so does every later round.
        time.advance(20);
        assert_eq!(a.tick(), Tick::Held { gained: false });
        assert_eq!(a.term(SCOPE), Some(1));

        // The holder goes quiet; the lease runs out; the other node has it.
        time.advance(61);
        assert_eq!(b.tick(), Tick::Held { gained: true });
        assert_eq!(b.term(SCOPE), Some(2));
        assert!(!a.holds());
        assert_eq!(a.tick(), Tick::NotHeld { lost: false });

        // A planned handover does not wait for the TTL.
        assert!(b.release());
        assert_eq!(a.tick(), Tick::Held { gained: true });
        assert_eq!(a.term(SCOPE), Some(3));
    }

    #[test]
    fn epochs_are_issued_once_and_above_the_callers_own_mark() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let (a, b) = (keeper(&store, "a", &time), keeper(&store, "b", &time));
        a.tick();

        // A fleet already at epoch 41 when the lease is first used.
        let first = a.issue(SCOPE, 41).unwrap();
        assert_eq!((first.epoch, first.follows), (42, None));
        a.confirm(SCOPE, 42, &[1; 32]).unwrap();

        // The other node knows of nothing past 30, and still cannot be
        // issued an epoch that was already used.
        assert!(a.release());
        b.tick();
        let next = b.issue(SCOPE, 30).unwrap();
        assert_eq!((next.epoch, next.follows), (43, Some([1; 32])));
        assert_eq!(b.issue(SCOPE, 30).unwrap().epoch, 44);
        // Only the last epoch issued can be confirmed.
        assert_eq!(b.confirm(SCOPE, 43, &[2; 32]), Err(LeaseRefusal::Lost));
    }

    #[test]
    fn a_holder_paused_past_its_lease_is_not_cleared_to_publish() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        // The paused node's clock stops with it.
        let frozen = Hand::default();
        let (a, b) = (keeper(&store, "a", &frozen), keeper(&store, "b", &time));
        a.tick();
        let issued = a.issue(SCOPE, 0).unwrap();

        // `a` is paused while signing. The store's clock goes on.
        time.advance(61);
        assert_eq!(b.tick(), Tick::Held { gained: true });
        let taken = b.issue(SCOPE, 0).unwrap();
        assert!(taken.epoch > issued.epoch);

        // `a` wakes believing it still holds the lease. The store disagrees.
        assert!(a.holds());
        assert_eq!(
            a.confirm(SCOPE, issued.epoch, &[9; 32]),
            Err(LeaseRefusal::Lost)
        );
        assert!(!a.holds());
        b.confirm(SCOPE, taken.epoch, &[2; 32]).unwrap();
    }

    #[test]
    fn a_node_stops_relying_on_the_lease_before_the_store_expires_it() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let (a, b) = (keeper(&store, "a", &time), keeper(&store, "b", &time));
        a.tick();

        // Inside the margin: this node will not start anything, though the
        // store would still let it.
        time.advance(46);
        assert!(!a.holds());
        assert_eq!(a.issue(SCOPE, 0), Err(LeaseRefusal::NotHeld));
        assert_eq!(b.tick(), Tick::NotHeld { lost: false });
        assert!(store.peek(SCOPE).unwrap().unwrap().live);
    }

    #[test]
    fn with_the_store_unreachable_nobody_signs() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let (a, b) = (keeper(&store, "a", &time), keeper(&store, "b", &time));
        a.tick();
        store.set_unreachable(true);

        // The holder may finish nothing: it cannot be issued an epoch.
        assert_eq!(a.tick(), Tick::Unavailable { holding: true });
        assert!(matches!(
            a.issue(SCOPE, 0),
            Err(LeaseRefusal::Unavailable(_))
        ));
        assert_eq!(b.tick(), Tick::Unavailable { holding: false });

        // And after its deadline it does not even believe it holds it.
        time.advance(60);
        assert_eq!(a.tick(), Tick::Unavailable { holding: false });
        assert!(!a.holds() && !b.holds());

        // Back again: exactly one of them gets it.
        store.set_unreachable(false);
        assert_eq!(b.tick(), Tick::Held { gained: true });
        assert_eq!(a.tick(), Tick::NotHeld { lost: false });
    }

    #[test]
    fn a_holder_accounts_for_what_the_one_counter_numbered() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let (a, b) = (keeper(&store, "a", &time), keeper(&store, "b", &time));
        a.tick();
        a.confirm(SCOPE, a.issue(SCOPE, 0).unwrap().epoch, &[1; 32])
            .unwrap();
        assert!(!b.accounts_for(SCOPE, 1, &[1; 32]), "b holds nothing");

        // b takes over without ever having been given a's generation.
        a.release();
        b.tick();
        assert!(b.accounts_for(SCOPE, 1, &[1; 32]));
        let issued = b.issue(SCOPE, 0).unwrap();
        assert!(
            b.accounts_for(SCOPE, 1, &[1; 32]),
            "until one of b's is cleared"
        );
        b.confirm(SCOPE, issued.epoch, &[2; 32]).unwrap();

        // From then on: older than b's, or b's own. Nothing else.
        assert!(b.accounts_for(SCOPE, 1, &[1; 32]));
        assert!(b.accounts_for(SCOPE, issued.epoch, &[2; 32]));
        assert!(!b.accounts_for(SCOPE, issued.epoch, &[9; 32]));
        assert!(!b.accounts_for(SCOPE, issued.epoch + 1, &[9; 32]));
        assert!(!b.accounts_for("another:scope", 1, &[1; 32]));
        // Renewing forgets none of it.
        b.tick();
        assert!(!b.accounts_for(SCOPE, issued.epoch + 1, &[9; 32]));
        assert!(b.accounts_for(SCOPE, issued.epoch, &[2; 32]));
    }

    /// A lease found lost by a pass, not by a renewal, is still reported as
    /// lost by the renewal that follows: that report is the audit record.
    #[test]
    fn a_lease_a_pass_found_lost_is_reported_lost() {
        let (hands, clock) = (Hand::default(), Hand::default());
        let store = MemoryLease::new(hands.clock());
        let (a, b) = (keeper(&store, "a", &clock), keeper(&store, "b", &clock));
        assert_eq!(a.tick(), Tick::Held { gained: true });
        // The database's clock runs past the lease; this node's has not.
        hands.advance(61);
        assert_eq!(b.tick(), Tick::Held { gained: true });
        assert_eq!(a.issue(SCOPE, 0), Err(LeaseRefusal::Lost));
        assert_eq!(a.tick(), Tick::NotHeld { lost: true });
        // Said once.
        assert_eq!(a.tick(), Tick::NotHeld { lost: false });
    }

    /// A release the store never heard leaves the lease live there until it
    /// expires; the node says so instead of reporting a clean handover.
    #[test]
    fn a_release_the_store_did_not_hear_is_said() {
        let clock = Hand::default();
        let store = MemoryLease::new(clock.clock());
        let a = keeper(&store, "a", &clock);
        a.tick();
        store.set_unreachable(true);
        assert!(a.release());
        assert!(
            a.last_error().is_some(),
            "the failed release is not reported"
        );
        store.set_unreachable(false);
        assert!(store.peek(SCOPE).unwrap().unwrap().live);

        // A release that reached the store leaves nothing to report.
        a.tick();
        assert!(a.release());
        assert_eq!(a.last_error(), None);
        assert!(!store.peek(SCOPE).unwrap().unwrap().live);
    }

    /// Epochs taken and not published are counted, for an alert: nothing
    /// else shows a signer that signs and discards pass after pass.
    #[test]
    fn epochs_issued_and_never_cleared_are_counted() {
        let clock = Hand::default();
        let store = MemoryLease::new(clock.clock());
        let a = keeper(&store, "a", &clock);
        a.tick();
        let first = a.issue(SCOPE, 0).unwrap();
        a.confirm(SCOPE, first.epoch, &[1; 32]).unwrap();
        a.issue(SCOPE, 0).unwrap();
        assert_eq!(a.unpublished_epochs(), 0, "a pass in progress is not a gap");
        a.issue(SCOPE, 0).unwrap();
        a.issue(SCOPE, 0).unwrap();
        assert_eq!(a.unpublished_epochs(), 2);
        let last = a.issue(SCOPE, 0).unwrap();
        a.confirm(SCOPE, last.epoch, &[2; 32]).unwrap();
        a.issue(SCOPE, 0).unwrap();
        assert_eq!(a.unpublished_epochs(), 3);
    }

    /// One epoch, one cleared bundle: the store does not clear a second
    /// manifest under an epoch it has cleared, whoever asks. Two processes
    /// under one holder name are one holder to the store, and this is what
    /// is left to keep them from both publishing an epoch.
    #[test]
    fn an_epoch_is_cleared_for_one_bundle() {
        let clock = Hand::default();
        let store = MemoryLease::new(clock.clock());
        assert_eq!(store.acquire(SCOPE, "a", TTL).unwrap(), Some(1));
        let epoch = store.issue(SCOPE, "a", 1, 0).unwrap().unwrap().epoch;
        assert!(store.confirm(SCOPE, "a", 1, epoch, &[1; 32]).unwrap());
        // Asked again for the same bundle: the same answer.
        assert!(store.confirm(SCOPE, "a", 1, epoch, &[1; 32]).unwrap());
        // Another bundle under that epoch: no.
        assert!(!store.confirm(SCOPE, "a", 1, epoch, &[2; 32]).unwrap());
        let next = store.issue(SCOPE, "a", 1, 0).unwrap().unwrap();
        assert_eq!(next.follows, Some([1; 32]));
        assert!(store.confirm(SCOPE, "a", 1, next.epoch, &[2; 32]).unwrap());
    }

    #[test]
    fn a_store_behind_the_node_is_said_before_the_lease_is_taken() {
        let row = |epoch| LeaseRow {
            holder: "a".into(),
            term: 1,
            live: true,
            epoch,
            confirmed_epoch: epoch,
        };
        // The usual case: the store has numbered at least what this node holds.
        assert_eq!(numbering_note(Some(&row(500)), Some(500)), None);
        assert_eq!(numbering_note(Some(&row(501)), Some(480)), None);
        assert_eq!(numbering_note(Some(&row(3)), None), None);
        // A new or restored store.
        for row in [None, Some(row(120))] {
            let note = numbering_note(row.as_ref(), Some(500)).unwrap();
            assert!(
                note.contains("behind the epoch this node holds (500)"),
                "{note}"
            );
        }
        // A new store and an empty node: epoch 1.
        let note = numbering_note(None, None).unwrap();
        assert!(note.contains("starts at epoch 1"), "{note}");
    }

    #[test]
    fn a_node_holds_all_of_its_scopes_or_none() {
        let time = Hand::default();
        let store = MemoryLease::new(time.clock());
        let both = |name: &str| {
            LeaseKeeper::new(
                Arc::new(store.clone()),
                name.into(),
                vec!["p:bb".into(), "p:aa".into()],
                TTL,
                MARGIN,
                time.clock(),
            )
        };
        // Another node holds the second scope only.
        store.acquire("p:bb", "other", TTL).unwrap();
        let a = both("a");
        assert_eq!(a.tick(), Tick::NotHeld { lost: false });
        // It did not keep the first one.
        assert!(!store.peek("p:aa").unwrap().unwrap().live);

        store.release("p:bb", "other", 1).unwrap();
        assert_eq!(a.tick(), Tick::Held { gained: true });
        assert!(a.is_fresh("p:aa") && a.is_fresh("p:bb"));
        let issued = a.issue("p:aa", 0).unwrap();
        a.confirm("p:aa", issued.epoch, &[1; 32]).unwrap();
        assert!(!a.is_fresh("p:aa") && a.is_fresh("p:bb"));
        // Renewing does not make a scope fresh again.
        a.tick();
        assert!(!a.is_fresh("p:aa") && a.is_fresh("p:bb"));
    }
}
