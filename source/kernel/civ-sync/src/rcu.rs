// CEP:FILE: source/kernel/civ-sync/src/rcu.rs
// CEP:WHAT: The RCU/epoch reclamation model (design.md 3.5.4, ticket CEP-98): a bounded read-side critical-section nesting counter, epoch-advancing synchronize that requires a reader-free grace moment, and a bounded deferred-free queue whose entries become reclaimable exactly one epoch-advance after their defer, with fail-closed nesting, epoch-ceiling, and capacity paths.
// CEP:WHY: design.md 3.5.4 mandates that "a writer MUST NOT reclaim an object until every reader that could hold a reference has passed through the required quiescent state or equivalent proof condition", and design.md 3.5.7 lists "RCU/epoch reclamation does not reclaim an object visible to a valid reader" as a mandatory verification objective; the epoch-accounting argument that discharges both is a state-machine property this model pins (every reachable reclaim is preceded by a grace advance that no surviving reader could have slept through) before the kernel port pays for cross-CPU quiescent states (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: read_lock returns RecursionLimit at the nesting bound; read_unlock returns NotHeld at nesting zero; synchronize returns Err(EpochOverflow) at the u64 epoch ceiling (transactional) and Ok(false) while a reader is nested (grace pending, not an error); defer returns DeferredFull at the queue capacity; reclaim returns InvalidArgument for an undersized caller buffer; every error leaves epoch, nesting, and the deferred queue unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's epoch realization is LOCK XADD on the global epoch word with Ordering::Release on the grace advance and Ordering::Acquire on the read-side epoch snapshot, per-CPU nesting counters reached through this-cpu addressing with preemption masking, and a per-CPU quiescent-state report feeding the grace detector (ticket CEP-96; the single-epoch, single-nesting-counter model here is the accounting core those per-CPU reports must aggregate; decided, recorded here; the instruction sequence, per-CPU aggregation, hotplug, and stalled-reader policy are the port). Cookies are opaque u64 handles the caller assigns (the model never dereferences them); the deferred backing is caller-owned and exclusively borrowed; the deferred queue is FIFO and its entries' epochs are non-decreasing by construction (the epoch never decreases and entries defer at the current epoch, so the reclaimable set is always an FIFO prefix); the caller follows the publish protocol (an object is unlinked from the structure BEFORE defer, so readers that start after the defer cannot acquire a new reference — the classic RCU unlink-then-defer contract, whose pointer-level enforcement is outside the model); the model tracks one reader domain (cross-CPU grace aggregation is the port's scope).
// CEP:COST: read_lock, read_unlock, synchronize, defer O(1); reclaim O(reclaimable); accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/rcu_tests.rs; registry entries CS-a158..CS-a162.
// CEP:SECURITY: Cookies and nesting counts are untrusted (threat model TM-2): the nesting bound cannot wrap (RecursionLimit), the epoch cannot wrap (EpochOverflow), deferred capacity is a typed refusal (never a silent drop or an unsafe early reclaim), and reclaim only ever returns entries whose grace has provably passed.

//! RCU/epoch reclamation: nesting, grace, and the deferred-free queue.

use crate::error::SyncError;

/// The read-side nesting bound: the maximum number of nested read-side
/// critical sections (design.md 3.5.4 reader entry/exit).
///
/// The `nesting` field counts entries in `[0, RCU_NESTING_LIMIT]`; the
/// `RCU_NESTING_LIMIT + 1`-th nested entry fails closed with
/// `SyncError::RecursionLimit` (the same bounded-recursion discipline
/// the mutex applies; u32 storage with a 16 limit makes the checked
/// increment overflow-free).
// CEP:WHAT: The named read-side nesting bound constant (16) for the RCU model.
// CEP:WHY: Standards Law 7 bans unnamed hard-coded assumptions; the nesting bound must be a named, justified constant, and u32 storage with a 16 limit makes the checked increment overflow-free by construction.
// CEP:STATUS: complete
// CEP:FAILURE: none; the constant is data. Exceeding it at runtime is SyncError::RecursionLimit.
// CEP:ASSUMES: 16 nested read-side critical sections are sufficient (a deeper nesting is a caller defect, the same judgment the mutex's RECURSION_LIMIT records).
// CEP:COST: O(1) comparison against a constant.
// CEP:EVIDENCE: cargo test -p civ-sync test_rcu_nesting_bound.
// CEP:SECURITY: Bounded nesting prevents counter wraparound being used to alias nesting levels.
pub const RCU_NESTING_LIMIT: u32 = 16;

/// One deferred-free queue entry: the caller's opaque cookie and the
/// epoch at which it was deferred.
// CEP:WHAT: The deferred-free record: one opaque u64 cookie plus the epoch at defer time.
// CEP:WHY: The queue's backing is caller-provided, so the entry type must be nameable and constructible; the epoch field is the grace witness the reclaim rule compares against the current epoch, and private fields keep records creatable only through the vacant constructor and the checked defer path.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths of its own.
// CEP:ASSUMES: Vacant entries are never read (only the live ring is read); the cookie is never dereferenced by this crate.
// CEP:COST: O(1) per access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync rcu suite.
// CEP:SECURITY: The cookie is the caller's own handle; the record grants no authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeferredEntry {
    cookie: u64,
    epoch: u64,
}

impl DeferredEntry {
    /// A backing filler record: the content is irrelevant because only
    /// the live ring is ever read.
    // CEP:WHAT: Constructs the backing-filler deferred entry.
    // CEP:WHY: Callers size their queue with fixed arrays; the constructor makes the fill mechanical while the live-ring discipline makes the filler's content unobservable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Never read before a defer overwrites the slot.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-sync rcu suite.
    // CEP:SECURITY: The filler grants no authority; its cookie is never observable.
    pub const fn vacant() -> Self {
        Self {
            cookie: 0,
            epoch: 0,
        }
    }

    /// The deferred cookie.
    // CEP:WHAT: Returns the entry's cookie.
    // CEP:WHY: Reclaim hands the caller its own cookies back; observation of the record's payload.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The cookie is only meaningful to the deferring caller.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Read-only observation of the caller's own handle.
    #[inline]
    pub const fn cookie(&self) -> u64 {
        self.cookie
    }

    /// The epoch at which the entry was deferred.
    // CEP:WHAT: Returns the entry's defer epoch (the grace witness).
    // CEP:WHY: The reclaim rule compares this against the current epoch (reclaimable iff strictly older); the accessor is the exactness witness for tests asserting the one-grace rule.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The epoch was current at defer time.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Read-only observation.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// The RCU/epoch reclamation state machine over caller-provided deferred
/// backing.
///
/// # The grace argument (why reclaim is safe — every path)
///
/// An entry deferred at epoch `E` becomes reclaimable exactly when the
/// current epoch is strictly greater than `E`. The epoch only advances
/// inside `synchronize`, and only when `nesting == 0`: at that moment no
/// read-side critical section is active, so every reader that could have
/// been active at or before the defer moment has exited (a reader nested
/// across the defer would have kept `nesting > 0` and blocked the
/// advance). Readers that START after the defer cannot hold a reference
/// under the documented unlink-then-defer protocol (the object is
/// unreachable to new readers before the defer call). Therefore a
/// reclaimable entry is not visible to any valid reader — design.md
/// 3.5.4's quiescent-state condition, discharged by accounting alone.
/// Every mutation path preserves this: `read_lock`/`read_unlock` move
/// only `nesting`; `synchronize` advances the epoch only at `nesting ==
/// 0`; `defer` enqueues at the current epoch; `reclaim` pops only the
/// prefix with `entry.epoch < epoch`. The `u64::MAX` epoch ceiling fails
/// closed (`EpochOverflow`) rather than wrapping, so the strict-greater
/// comparison never aliases.
///
/// # State and transitions
///
/// `epoch` is the global epoch (grace counter), `nesting` the read-side
/// critical-section depth of the modeled reader domain, and `deferred`
/// the FIFO of `(cookie, defer_epoch)` entries. Invariants:
///
/// 1. `nesting <= RCU_NESTING_LIMIT` (fail-closed at the bound).
/// 2. `deferred` entries' epochs are non-decreasing in FIFO order (the
///    epoch never decreases; entries defer at the current epoch), so the
///    reclaimable set is always an FIFO prefix.
/// 3. The epoch advances only through `synchronize` at `nesting == 0`,
///    by exactly one.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `read_lock`: the nesting increment. Intended x86-64 mapping:
///   `LOCK INC` on the per-CPU nesting counter with preemption masking
///   (the port's per-CPU counter; ticket CEP-96). Modeled
///   memory-ordering contract: Acquire — the reader's subsequent reads
///   observe every write published before the epoch it snapshots.
/// * `read_unlock`: the nesting decrement (`LOCK DEC`); Release.
/// * `synchronize` (the grace advance): the epoch increment. Mapping:
///   `LOCK XADD`/`LOCK INC` on the global epoch word. Modeled contract:
///   Release — the advance publishes the grace boundary that reclaim's
///   comparisons observe.
/// * `defer`: the entry's write into the FIFO tail (plain stores under
///   the port's deferred-queue lock).
/// * `reclaim`: the FIFO-prefix drain (plain stores under the same
///   lock); each returned cookie's grace is the epoch comparison, exact.
///
/// # Model boundary
///
/// This type models one reader domain's accounting. Cross-CPU quiescent
/// states, per-CPU nesting aggregation, hotplug (CPU offline reporting),
/// stalled-reader policy and memory-pressure backpressure (design.md
/// 3.5.4's offline-participant mandate), and the actual memory free are
/// the kernel port's scope (ticket CEP-96 residual, ticketed in the
/// CEP-98 ledger row).
// CEP:WHAT: The RCU/epoch model: bounded nesting counter, epoch-grace synchronize, and the bounded deferred-free FIFO whose prefix reclaim is exactly the entries whose grace has passed.
// CEP:WHY: design.md 3.5.4/3.5.7's reclamation-safety mandates; the grace argument above is the whole safety content of epoch-based reclamation, and the model makes every step of it checkable (nesting blocks the advance, the advance gates the reclaim, the ceiling refuses the wrap) instead of an appeal to reader discipline.
// CEP:STATUS: complete
// CEP:FAILURE: RecursionLimit at the nesting bound; NotHeld on underflowed read_unlock; EpochOverflow at the epoch ceiling (transactional); DeferredFull at the deferred capacity; InvalidArgument for an undersized reclaim buffer; all with epoch, nesting, and queue unchanged; no panic.
// CEP:ASSUMES: Opaque u64 cookies; one reader domain; the unlink-then-defer caller protocol; the epoch-sorted deferred FIFO (invariant 2); caller-owned deferred backing.
// CEP:COST: nesting/synchronize/defer O(1); reclaim O(reclaimable); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/rcu_tests.rs.
// CEP:SECURITY: TM-2: no wrap on any counter, no silent drop or early reclaim on capacity pressure, and reclaim returns only provably-grace-passed entries.
#[derive(Debug)]
pub struct Rcu<'a> {
    epoch: u64,
    nesting: u32,
    deferred: &'a mut [DeferredEntry],
    head: usize,
    count: usize,
}

impl<'a> Rcu<'a> {
    /// Constructs the RCU domain at epoch zero with no reader nested and
    /// an empty deferred queue over the caller's backing.
    // CEP:WHAT: Constructs the empty RCU domain over caller-provided deferred backing.
    // CEP:WHY: Caller-provided backing keeps the crate allocation-free and the deferred capacity an explicit caller decision (Law 1) — the memory-pressure backpressure design.md 3.5.4 demands surfaces as the reachable DeferredFull refusal instead of hidden growth; a zero-length backing is a legal degenerate domain whose defers fail closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (the degenerate domain refuses defers, it does not fail construction).
    // CEP:ASSUMES: The caller owns the backing exclusively for the domain's lifetime; only the live ring is ever read.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Backing contents are untrusted and never read before being written by defer.
    #[inline]
    pub fn new(deferred_backing: &'a mut [DeferredEntry]) -> Self {
        Self {
            epoch: 0,
            nesting: 0,
            deferred: deferred_backing,
            head: 0,
            count: 0,
        }
    }

    /// Enters (or nests into) the read-side critical section, returning
    /// the epoch snapshot the section runs in.
    ///
    /// Each call increments the nesting counter; the bound is
    /// `RCU_NESTING_LIMIT`, above which the call fails closed with
    /// `SyncError::RecursionLimit` and nothing changes.
    // CEP:ID: CS-a158
    // CEP:WHAT: Applies the reader entry: increments the nesting counter and returns the current epoch snapshot, refusing the nesting bound transactionally.
    // CEP:WHY: design.md 3.5.4's reader entry with the mandated linearization-point declaration; returning the epoch snapshot gives the read side the value its grace reasoning depends on (a reader holding a snapshot from epoch E can rely on every entry deferred before E staying unreclaimed while it is nested, which the grace argument guarantees), and the bound keeps the counter from wrapping.
    // CEP:STATUS: complete
    // CEP:FAILURE: RecursionLimit when nesting is at RCU_NESTING_LIMIT; nesting and epoch unchanged; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: The LOCK INC per-CPU realization and preemption masking are the port scope (ticket CEP-96); the returned snapshot equals the epoch at the linearization point.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_nesting_bound, test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: TM-2: the nesting depth is bounded and fail-closed; the snapshot leaks only the public epoch.
    pub fn read_lock(&mut self) -> Result<u64, SyncError> {
        if self.nesting == RCU_NESTING_LIMIT {
            return Err(SyncError::RecursionLimit);
        }
        self.nesting += 1;
        Ok(self.epoch)
    }

    /// Exits one level of the read-side critical section.
    ///
    /// Fails closed with `SyncError::NotHeld` at nesting zero (an
    /// unbalanced exit is a caller defect, refused rather than wrapped).
    // CEP:ID: CS-a159
    // CEP:WHAT: Applies the reader exit: decrements the nesting counter, refusing an unbalanced exit (NotHeld) transactionally.
    // CEP:WHY: design.md 3.5.4's reader exit with the mandated linearization-point declaration; the nesting counter is the grace detector's input, so an underflowed counter (a wrap into a fake nesting) would corrupt every later grace decision — the refusal is the safety property.
    // CEP:STATUS: complete
    // CEP:FAILURE: NotHeld when nesting == 0; nesting and epoch unchanged; no panic (the guarded decrement cannot underflow).
    // CEP:ASSUMES: The LOCK DEC realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_nesting_bound, test_rcu_transactionality.
    // CEP:SECURITY: TM-2: the counter can never wrap into a forged nesting level.
    pub fn read_unlock(&mut self) -> Result<(), SyncError> {
        if self.nesting == 0 {
            return Err(SyncError::NotHeld);
        }
        self.nesting -= 1;
        Ok(())
    }

    /// Advances the epoch when the grace condition holds.
    ///
    /// `Ok(true)`: the grace moment was observed (`nesting == 0`: no
    /// reader is active) and the epoch advanced by exactly one — every
    /// deferred entry older than the new epoch has now passed its grace.
    /// `Ok(false)`: a reader is still nested; the grace is pending and
    /// the caller's blocking policy retries (the model does not block).
    /// `Err(SyncError::EpochOverflow)`: the epoch is at `u64::MAX`; the
    /// advance is refused with nothing changed (a wrap would alias
    /// stale defer epochs and void the grace argument's strict-greater
    /// comparison).
    // CEP:ID: CS-a160
    // CEP:WHAT: Applies the grace advance: when no reader is nested advances the epoch by exactly one (Ok(true)), otherwise reports grace pending (Ok(false)), refusing the u64 epoch ceiling transactionally (EpochOverflow).
    // CEP:WHY: design.md 3.5.4's grace-period detection and epoch advancement with the mandated linearization-point declaration; making the advance conditional on nesting == 0 IS the quiescent-state proof condition the reclamation-safety mandate names, and the ceiling refusal keeps the epoch ordering (the comparison reclaim depends on) total over the counter's life.
    // CEP:STATUS: complete
    // CEP:FAILURE: Ok(false) with nothing changed while a reader is nested; EpochOverflow at u64::MAX with nothing changed; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: The LOCK XADD global-epoch realization and the cross-CPU grace aggregation are the port scope (ticket CEP-96); blocking on Ok(false) is the caller's policy.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim, test_rcu_transactionality.
    // CEP:SECURITY: TM-2: the epoch cannot wrap, so no stale defer epoch can masquerade as grace-passed.
    pub fn synchronize(&mut self) -> Result<bool, SyncError> {
        if self.nesting > 0 {
            return Ok(false);
        }
        if self.epoch == u64::MAX {
            return Err(SyncError::EpochOverflow);
        }
        self.epoch += 1;
        Ok(true)
    }

    /// Enqueues one deferred free at the current epoch.
    ///
    /// The cookie is the caller's opaque handle (the model never
    /// dereferences it); the entry becomes reclaimable after the epoch
    /// advances past its defer epoch (see [`Rcu::synchronize`]). The
    /// caller must have unlinked the object from its structure before
    /// this call (the unlink-then-defer protocol). Fails closed with
    /// `SyncError::DeferredFull` at the queue capacity — the
    /// memory-pressure backpressure design.md 3.5.4 requires, as a typed
    /// refusal rather than a silent drop or an unsafe early reclaim.
    // CEP:ID: CS-a161
    // CEP:WHAT: Applies the deferred enqueue: records the cookie at the current epoch at the FIFO tail, refusing capacity exhaustion (DeferredFull) transactionally.
    // CEP:WHY: design.md 3.5.4's deferred destructor execution with bounded capacity; recording the defer epoch is what makes the grace gating exact, and the capacity refusal makes the retained-memory accounting (the stalled-writer backpressure) observable instead of silent.
    // CEP:STATUS: complete
    // CEP:FAILURE: DeferredFull when the backing is exhausted; epoch, nesting, and queue unchanged; no panic (the write path runs only when count < capacity, so the modulo divisor is nonzero and the tail index is in range).
    // CEP:ASSUMES: The cookie is opaque; the unlink-then-defer protocol was followed; the deferred-queue lock realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim, test_rcu_transactionality.
    // CEP:SECURITY: TM-2: no entry is silently dropped or reclaimed early under capacity pressure.
    pub fn defer(&mut self, cookie: u64) -> Result<(), SyncError> {
        if self.count == self.deferred.len() {
            return Err(SyncError::DeferredFull);
        }
        let tail = self.wrap(self.head + self.count);
        self.deferred[tail] = DeferredEntry {
            cookie,
            epoch: self.epoch,
        };
        self.count += 1;
        Ok(())
    }

    /// Reclaims every entry whose grace has passed, writing the cookies
    /// into the caller's buffer in FIFO order and returning the count.
    ///
    /// The reclaimable set is the FIFO prefix of entries deferred
    /// strictly before the current epoch (invariant 2 makes it a
    /// prefix). The buffer must have room for the whole prefix,
    /// otherwise the operation fails closed with
    /// `SyncError::InvalidArgument` and reclaims nothing: a truncated
    /// reclaim would silently strand grace-passed entries (unbounded
    /// retention, the failure design.md 3.5.4's memory-pressure mandate
    /// exists to prevent).
    // CEP:ID: CS-a162
    // CEP:WHAT: Applies the prefix reclaim: pops every deferred entry whose defer epoch is strictly older than the current epoch, writing the cookies FIFO into a caller buffer sized for the full prefix, refusing undersized buffers without mutation.
    // CEP:WHY: design.md 3.5.4's deferred destructor execution with the 3.5.7 "does not reclaim an object visible to a valid reader" objective; the strict-older comparison is the exact grace gate (the grace argument above proves every prefix entry is invisible to valid readers), and the no-truncation refusal keeps the drain complete.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument when reclaimed.len() < the reclaimable prefix; nothing reclaimed; no panic.
    // CEP:ASSUMES: The prefix property (invariant 2) holds; the actual memory free (destructors) is the port's scope (ticket CEP-96).
    // CEP:COST: O(reclaimable).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim, test_rcu_prefix_invariant_and_wrap.
    // CEP:SECURITY: TM-2: only grace-passed entries are returned; a live-reader epoch cannot be reclaimed past (the grace argument's every path).
    pub fn reclaim(&mut self, reclaimed: &mut [u64]) -> Result<usize, SyncError> {
        let target = self.reclaimable();
        if reclaimed.len() < target {
            return Err(SyncError::InvalidArgument);
        }
        if target == 0 {
            return Ok(0);
        }
        let mut index = 0;
        while index < target {
            reclaimed[index] = self.deferred[self.wrap(self.head + index)].cookie;
            index += 1;
        }
        self.head = self.wrap(self.head + target);
        self.count -= target;
        Ok(target)
    }

    /// The number of deferred entries whose grace has already passed
    /// (the reclaimable FIFO prefix).
    // CEP:WHAT: Returns the reclaimable prefix length.
    // CEP:WHY: Callers sizing reclaim buffers need the exact prefix bound before the drain; single-sourced from the same epoch comparison reclaim applies.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 2 (epoch-sorted FIFO) holds, so the prefix scan stops at the first non-reclaimable entry.
    // CEP:COST: O(prefix).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_prefix_invariant_and_wrap.
    // CEP:SECURITY: Reveals the accounting, not the cookies.
    pub fn reclaimable(&self) -> usize {
        let mut index = 0;
        while index < self.count {
            if self.deferred[self.wrap(self.head + index)].epoch >= self.epoch {
                break;
            }
            index += 1;
        }
        index
    }

    /// The current epoch (the value `read_lock` snapshots and
    /// `synchronize` advances).
    // CEP:WHAT: Returns the current epoch.
    // CEP:WHY: The epoch is the grace authority; observation without mutation, the read side's snapshot source.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The epoch only advances through synchronize (enforced by the single mutation site).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Public accounting; no internal state leaked.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The current read-side nesting depth (zero outside any read-side
    /// critical section).
    // CEP:WHAT: Returns the nesting depth.
    // CEP:WHY: The grace detector's input witness; pairs with synchronize's Ok(false) arm.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: nesting <= RCU_NESTING_LIMIT (enforced by read_lock).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_nesting_bound.
    // CEP:SECURITY: Reveals the depth, not the epoch snapshot history.
    #[inline]
    pub const fn nesting(&self) -> u32 {
        self.nesting
    }

    /// The number of deferred entries currently queued.
    // CEP:WHAT: Returns the deferred-queue depth.
    // CEP:WHY: Pairs with capacity for the backpressure accounting (retained memory = deferred_len).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: count <= capacity (enforced by defer).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Reveals the accounting, not the cookies.
    #[inline]
    pub const fn deferred_len(&self) -> usize {
        self.count
    }

    /// The deferred queue's capacity: the length of the caller's
    /// backing.
    // CEP:WHAT: Returns the deferred-queue capacity (backing length).
    // CEP:WHY: The backpressure bound's caller-facing value; single-sourced from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The backing length is fixed for the domain's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
    // CEP:SECURITY: Reveals the capacity, not the entries.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.deferred.len()
    }

    // CEP:WHAT: Wraps one ring position modulo the capacity.
    // CEP:WHY: The wrap arithmetic's single site; count < capacity on every write path keeps the divisor nonzero and the index in range (the degenerate zero-capacity domain never reaches a write).
    // CEP:STATUS: complete
    // CEP:FAILURE: none on every reachable path (count > 0 implies capacity > 0 for every read; defer's capacity guard implies the same for writes).
    // CEP:ASSUMES: self.deferred.len() > 0 whenever a wrap result is used (enforced by defer's guard; the prefix scans run only when count > 0).
    // CEP:COST: O(1); one modulo.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_prefix_invariant_and_wrap.
    fn wrap(&self, position: usize) -> usize {
        position % self.deferred.len()
    }
}

#[cfg(test)]
mod tests {
    //! Unit test for the epoch ceiling, reachable only through the
    //! private state witness (the same witness pattern the condition
    //! variable's cfg(test) module uses), because 2^64-1 grace advances
    //! are outside any test budget. Not compiled into any non-test
    //! build.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::Rcu;
    use crate::error::SyncError;

    /// Deferred backing slots for the ceiling scenario.
    const CEILING_DEFERRED: usize = 2;

    #[test]
    // CEP:WHAT: Places the domain at the u64 epoch ceiling through the private state witness with a reader nested, then asserts synchronize reports the pending grace first and fails closed with EpochOverflow once the reader exits, while the epoch and queue stay unchanged on the refusal.
    // CEP:WHY: Every documented error code needs a hitting test (standards 61.1); EpochOverflow is reachable in bounded time only through the state witness, so this unit test pins the refusal the RCU matrices reference.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
    // CEP:ASSUMES: Host test target; the ceiling is set directly because 2^64-1 advances are outside any test budget.
    // CEP:COST: offline test execution; O(1) per operation.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rcu_epoch_overflow_ceiling.
    fn test_rcu_epoch_overflow_ceiling() {
        let mut backing = [super::DeferredEntry::vacant(); CEILING_DEFERRED];
        let mut domain = Rcu::new(&mut backing);
        domain.read_lock().expect("enter");
        domain.epoch = u64::MAX;
        assert!(
            !domain.synchronize().unwrap(),
            "the nested reader keeps the grace pending even at the ceiling"
        );
        domain.read_unlock().expect("exit");
        let deferred_before = domain.deferred_len();
        assert_eq!(
            domain.synchronize().unwrap_err(),
            SyncError::EpochOverflow,
            "the grace advance at the ceiling fails closed"
        );
        assert_eq!(
            (domain.epoch(), domain.deferred_len()),
            (u64::MAX, deferred_before),
            "the ceiling refusal leaves the epoch and queue unchanged"
        );
    }
}
