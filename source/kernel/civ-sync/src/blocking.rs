// CEP:FILE: source/kernel/civ-sync/src/blocking.rs
// CEP:WHAT: The scheduler-side blocking integration model (design.md 3.4 and 14.2 runnable/blocked transitions, ticket CEP-98): a FIFO blocked-thread registry over caller-provided backing that consumes the mutex's MutexHeld would-block signal and the semaphore's queued-acquire result as park reasons, applies the runnable->blocked and blocked->runnable transitions transactionally, and hands the wake side the exact unpark inputs the primitives return.
// CEP:WHY: design.md 3.4.2 requires the scheduler to define blocking behavior for its classes and design.md 14.2 requires explicit state-machine models for the runnable and blocked transitions; the mutex and semaphore already compute the would-block signals (MutexHeld, Ok(false)) but nothing modeled the scheduler side that consumes them, which is the seam this module pins before the kernel port implements real park/unpark (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: park returns DuplicateWaiter for a thread id already blocked and QueueFull when the backing is exhausted; unpark returns NotHeld for an id that is not blocked; wake_all returns InvalidArgument for an undersized wake buffer; every error leaves the registry unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's realization is the scheduler's blocked-registry update inside the same critical section that queues the waiter on the primitive (plain stores; the primitive's LOCK-prefixed operation provides the ordering, ticket CEP-96; decided, recorded here; the runqueue insertion, context switch, and thread-state word are the port). Thread ids are opaque u64 values; the backing is caller-owned and exclusively borrowed; the model is single-owner and deterministic (one registry per scheduler domain; cross-CPU registries and migration while blocked are the port's scope); the blocked reason is diagnostic + wake-classification data only (the primitive's own queue, not this registry, is the wake authority for semaphores, condition variables, futexes, and rwlock writers).
// CEP:COST: park O(blocked) duplicate scan plus O(1) write; unpark O(blocked) scan plus O(blocked) compaction; wake_all O(blocked); accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/blocking_tests.rs; registry entries CS-a149/CS-a150.
// CEP:SECURITY: Thread ids are untrusted opaque values (threat model TM-2): a duplicate park cannot double-block one thread, an unpark of a runnable id is a typed refusal rather than a silent state corruption, and the registry never fabricates a wake (wake_all returns exactly the blocked set in arrival order).

//! Scheduler-side blocking: the runnable/blocked transition registry.

use crate::error::SyncError;
use crate::mutex::Mutex;

/// Why a thread is parked: the would-block signal that produced the park.
///
/// One variant per primitive whose wait result the scheduler side consumes:
/// the mutex's `Err(MutexHeld)` lock result, the semaphore's `Ok(false)`
/// queued-acquire result, and the futex-like wait's `Ok(true)`
/// compare-and-sleep result.
// CEP:WHAT: The park-reason vocabulary: mutex contention (with the holder captured), semaphore queue, and futex word (with the expected value).
// CEP:WHY: design.md 3.4/14.2 blocked-transition classification; naming the wake family per primitive lets the scheduler route unparks (a semaphore handoff wake and a futex value wake are different events) and lets the integration tests pin that each park reason came from exactly the documented branch of the producing primitive.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths of its own.
// CEP:ASSUMES: Constructed through the named constructors or the literal forms; the captured fields are diagnostics recorded at park time (they may go stale while parked; the primitive's own state is the authority).
// CEP:COST: O(1) construction; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
// CEP:SECURITY: The record leaks only what the parking caller already observed (the holder id, the expected word); it grants no authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParkedOn {
    /// Parked on a mutex whose acquisition returned `MutexHeld`: the
    /// captured holder is the owner at park time (diagnostic; the
    /// mutex's owner field stays the authority).
    MutexContention {
        /// The owner recorded by the mutex when the park was decided, or
        /// `None` when the mutex was observed unlocked (the caller should
        /// re-run the lock instead of sleeping).
        owner: Option<u64>,
    },
    /// Parked on a semaphore whose acquire returned the queued-acquire
    /// result (`Ok(false)`): the thread holds a queue slot and a later
    /// release hands the permit directly to it.
    SemaphoreQueue,
    /// Parked on a futex-like wait whose compare-and-sleep returned
    /// `Ok(true)`: the word equaled `expected` at the linearization
    /// point and the waiter is queued on the futex.
    FutexWord {
        /// The expected value the waiter compared against.
        expected: u32,
    },
}

impl ParkedOn {
    /// Captures the mutex-contention reason from the mutex observed at
    /// park time (the `Err(MutexHeld)` branch's consumption).
    // CEP:WHAT: Builds the mutex-contention park reason from the mutex's current owner.
    // CEP:WHY: The MutexHeld branch must record who holds the contended mutex (debugging and priority-inheritance inputs) without granting any authority over it; reading the owner through the accessor keeps the reason honest to the observed state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (an unlocked mutex yields the None owner, which the documented protocol treats as "retry, do not sleep").
    // CEP:ASSUMES: Called by the scheduler side while it can still observe the mutex (single-owner model: no state can change between the lock call and the park).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_mutex_integration_protocol.
    // CEP:SECURITY: The captured owner is a diagnostic copy; mutating it cannot affect the mutex.
    pub fn mutex_contention(mutex: &Mutex) -> Self {
        ParkedOn::MutexContention {
            owner: mutex.owner(),
        }
    }

    /// The semaphore-queue reason (the queued-acquire branch's encoding).
    // CEP:WHAT: Builds the semaphore-queue park reason.
    // CEP:WHY: The Ok(false) queued-acquire result carries no payload; the named constructor documents exactly which branch of Semaphore::acquire it encodes so the integration protocol stays one-to-one with the primitive's result set.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Called on the Ok(false) branch of Semaphore::acquire.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_semaphore_integration_protocol.
    // CEP:SECURITY: No authority carried; the semaphore's queue is the wake authority.
    pub const fn semaphore_queued() -> Self {
        ParkedOn::SemaphoreQueue
    }

    /// The futex-word reason (the compare-and-sleep branch's encoding).
    // CEP:WHAT: Builds the futex-word park reason carrying the compared expected value.
    // CEP:WHY: The Ok(true) branch of the futex wait is the queueing side of compare-and-sleep; recording the expected value gives the wake side the value-classification diagnostic without re-reading the word (which may have changed).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Called on the Ok(true) branch of the futex wait.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_futex_word_reason.
    // CEP:SECURITY: The expected value is the waiter's own predicate input; no word state is leaked to third parties beyond this registry.
    pub const fn futex_word(expected: u32) -> Self {
        ParkedOn::FutexWord { expected }
    }
}

/// One blocked-thread record: the thread id and its park reason.
// CEP:WHAT: The blocked-thread record: one opaque tid plus its ParkedOn reason.
// CEP:WHY: The registry's backing is caller-provided, so the entry type must be nameable and constructible by the caller; private fields keep records creatable only through the vacant constructor and the checked park path.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths of its own.
// CEP:ASSUMES: Vacant entries are never read (only the live ring [head, head+count) is read); enforced by the registry's operations.
// CEP:COST: O(1) per access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
// CEP:SECURITY: Records are written only by the checked park path; a caller cannot forge a blocked record through the public surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParkedRecord {
    tid: u64,
    on: ParkedOn,
}

impl ParkedRecord {
    /// A backing filler record: the content is irrelevant because only
    /// the live ring is ever read.
    // CEP:WHAT: Constructs the backing-filler record.
    // CEP:WHY: Callers size their registry with a fixed array; the constructor makes the fill mechanical while the registry's live-ring discipline makes the filler's content unobservable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Never read before a park overwrites the slot (guaranteed by the registry reading only the live ring).
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
    // CEP:SECURITY: The filler grants no authority; its tid is never observable.
    pub const fn vacant() -> Self {
        ParkedRecord {
            tid: 0,
            on: ParkedOn::SemaphoreQueue,
        }
    }
}

/// The scheduler-side blocked-thread registry: a FIFO ring of
/// `(tid, reason)` records over caller-provided backing.
///
/// # Integration protocol (the ticket's named consumption)
///
/// The mutex side (the `MutexHeld` signal):
///
/// 1. The caller runs `Mutex::lock(tid)`; on `Ok(())` it holds the mutex
///    and nothing parks.
/// 2. On `Err(SyncError::MutexHeld)` the scheduler side calls
///    `park_mutex_contention(tid, &mutex)`, which records the thread
///    blocked with the holder captured (the reason is a diagnostic; the
///    mutex's owner field stays the authority).
/// 3. On the owner's `Mutex::unlock(owner)` the releasing side wakes one
///    mutex-blocked thread of its policy (the mutex owns no queue by
///    design) — typically the FIFO-front blocked record — with
///    `unpark(tid)`, and the woken thread retries the lock.
///
/// The semaphore side (the queued-acquire result):
///
/// 1. The caller runs `Semaphore::acquire(tid)`; `Ok(true)` grants the
///    permit, nothing parks.
/// 2. `Ok(false)` is the queued-acquire result: the thread already holds
///    a FIFO slot on the semaphore, so the scheduler side calls
///    `park_semaphore_queued(tid)` — the blocked record's reason names
///    the wake family.
/// 3. A `Semaphore::release` that hands the permit off returns
///    `Ok(Some(tid))`: that exact id is the unpark input
///    (`unpark(tid)`); the woken thread already owns the permit and must
///    not re-run acquire.
///
/// The futex side (the compare-and-sleep result): `wait` returning
/// `Ok(true)` (the word matched and the waiter is queued) parks with
/// `ParkedOn::futex_word(expected)`; a futex wake dequeues waiters on the
/// futex's own queue and each woken id is the unpark input.
///
/// # State and transitions
///
/// `storage` is the caller's backing (capacity is its length), `head` is
/// the ring index of the longest-blocked thread, and `count` is the
/// number of blocked threads. Invariants:
///
/// 1. `count <= capacity`: `park` refuses with `SyncError::QueueFull`
///    when the ring is full.
/// 2. No tid is blocked twice: `park` scans the live ring and refuses
///    with `SyncError::DuplicateWaiter` (one thread, one blocked record).
/// 3. Arrival order is preserved for bulk wakes: `wake_all` unparks in
///    FIFO order (the ring is never reordered; `unpark` compacts the live
///    window preserving relative order).
/// 4. Every operation is transactional: on any error the ring contents,
///    `head`, and `count` are unchanged.
///
/// # Linearization points (design.md 3.4, design.md 13.2)
///
/// * `park`: the runnable->blocked transition is the record's write into
///   the tail slot plus the `count` increment (one transition; the port
///   executes it inside the same critical section that queues the waiter
///   on the primitive, plain stores). Modeled memory-ordering contract:
///   the blocked record is published before any wake-path read of it
///   (the port's critical section supplies the ordering).
/// * `unpark` / `wake_all`: the blocked->runnable transition is the
///   record's removal (the compaction step plus the `count` decrement,
///   one transition). Mapping: plain stores inside the scheduler's
///   runqueue critical section; the runqueue insertion itself is the
///   port's scope.
///
/// # Model boundary
///
/// This type models the blocked-thread registry deterministically. Real
/// park/unpark syscalls, the runqueue, context switching, priority
/// inheritance, and cross-CPU registries are the kernel port's scope
/// (ticket CEP-96); the primitive-side wait queues (semaphore, futex,
/// condvar, rwlock writers) remain the wake authorities, this registry
/// the scheduler's blocked-state view.
// CEP:WHAT: The blocked-thread registry: FIFO ring of (tid, reason) records with duplicate- and capacity-refusing park, order-preserving unpark, FIFO wake_all, and the documented consumption protocol for the mutex's MutexHeld result and the semaphore's queued-acquire result.
// CEP:WHY: design.md 3.4/14.2 require the runnable/blocked transitions to be modeled state machines; consuming the primitives' would-block results through one typed registry makes the scheduler-side seam exact (which thread, why, woken by which handoff) instead of an unmodeled promise, and the duplicate/capacity refusals keep the one-thread-one-blocked-record invariant the port's wake accounting depends on.
// CEP:STATUS: complete
// CEP:FAILURE: DuplicateWaiter and QueueFull on park; NotHeld on unpark of a runnable id; InvalidArgument for an undersized wake_all buffer; all with the registry unchanged; no panic (ring arithmetic is guarded by the count bound).
// CEP:ASSUMES: Opaque u64 thread ids; caller-owned exclusively-borrowed backing; one registry per scheduler domain in the model (cross-CPU scope is the port, ticket CEP-96); the reason fields are diagnostics captured at park time.
// CEP:COST: park O(blocked) scan; unpark O(blocked) scan plus compaction; wake_all O(blocked); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/blocking_tests.rs (CS-a149/CS-a150 are this module's transition functions).
// CEP:SECURITY: TM-2: untrusted tids cannot double-block or evict another thread's record; every refusal is typed and transactional; the registry fabricates no wakes.
#[derive(Debug)]
pub struct BlockSet<'a> {
    storage: &'a mut [ParkedRecord],
    head: usize,
    count: usize,
}

impl<'a> BlockSet<'a> {
    /// Builds the empty registry over the caller's backing store.
    ///
    /// The backing length is the capacity. A zero-length backing is a
    /// legal degenerate registry: it is forever empty and every park
    /// fails with `SyncError::QueueFull`.
    // CEP:WHAT: Constructs the empty blocked-thread registry over caller-provided backing.
    // CEP:WHY: Caller-provided backing keeps the crate allocation-free and the blocked capacity an explicit scheduler-side decision (Law 1); accepting zero capacity keeps the constructor total while parks fail closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (the degenerate registry refuses parks, it does not fail construction).
    // CEP:ASSUMES: The caller owns the backing exclusively for the registry's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1) validation and construction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_duplicate_park_and_capacity.
    // CEP:SECURITY: Backing contents are untrusted and never read before being written by park (only the live ring [head, head+count) is ever read).
    #[inline]
    pub fn new(backing: &'a mut [ParkedRecord]) -> Self {
        Self {
            storage: backing,
            head: 0,
            count: 0,
        }
    }

    /// Applies the runnable->blocked transition with an explicit reason.
    ///
    /// Fails closed with `SyncError::DuplicateWaiter` when the tid is
    /// already blocked (one thread, one blocked record) and with
    /// `SyncError::QueueFull` when the backing is exhausted; the registry
    /// is unchanged on both refusals.
    // CEP:ID: CS-a149
    // CEP:WHAT: Applies the runnable->blocked transition: appends the (tid, reason) record at the FIFO tail, refusing an already-blocked tid and capacity exhaustion transactionally.
    // CEP:WHY: design.md 3.4/14.2 runnable/blocked transitions with a declared linearization point; the duplicate refusal preserves the one-thread-one-record invariant the wake accounting needs (a double-blocked thread would be woken twice or stranded), and the capacity refusal makes the scheduler's blocked bound an explicit decision instead of a silent drop.
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter for a blocked tid and QueueFull when count == capacity; state unchanged on both; no panic (the write path runs only when count < capacity, so the modulo divisor is nonzero and the tail index is in range).
    // CEP:ASSUMES: Single-owner model; the record write is one linearized transition inside the port's queueing critical section (ticket CEP-96).
    // CEP:COST: O(count) duplicate scan plus O(1) write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_duplicate_park_and_capacity, test_blocking_transactionality.
    // CEP:SECURITY: TM-2: an untrusted tid cannot evict or shadow a blocked record; the scan is over the live ring only.
    pub fn park(&mut self, tid: u64, on: ParkedOn) -> Result<(), SyncError> {
        if self.blocked_on(tid).is_some() {
            return Err(SyncError::DuplicateWaiter);
        }
        if self.count == self.storage.len() {
            return Err(SyncError::QueueFull);
        }
        let tail = self.wrap(self.head + self.count);
        self.storage[tail] = ParkedRecord { tid, on };
        self.count += 1;
        Ok(())
    }

    /// Parks `tid` on the mutex-contention reason: the consumption of the
    /// mutex's `MutexHeld` would-block signal, with the holder captured.
    ///
    /// Equivalent to `park(tid, ParkedOn::mutex_contention(mutex))`; the
    /// named form exists so the integration protocol's branch is encoded
    /// in the call, not only in a comment.
    // CEP:WHAT: Parks the tid with the mutex-contention reason capturing the holder observed at park time.
    // CEP:WHY: Ticket CEP-98's blocking integration is defined by consuming MutexHeld; the dedicated method makes that consumption a typed entry point (the captured holder is the priority-inheritance and debugging input) while sharing park's single transition.
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter or QueueFull as for park, with the registry unchanged; no panic.
    // CEP:ASSUMES: Called on the Err(MutexHeld) branch of Mutex::lock, with the mutex observable (single-owner model).
    // CEP:COST: O(count) duplicate scan plus O(1) write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_mutex_integration_protocol.
    // CEP:SECURITY: The captured holder is a diagnostic copy with no authority; a hostile caller cannot corrupt the mutex through it.
    pub fn park_mutex_contention(&mut self, tid: u64, mutex: &Mutex) -> Result<(), SyncError> {
        self.park(tid, ParkedOn::mutex_contention(mutex))
    }

    /// Parks `tid` on the semaphore-queue reason: the consumption of the
    /// semaphore's queued-acquire result (`Ok(false)`).
    ///
    /// Equivalent to `park(tid, ParkedOn::semaphore_queued())`.
    // CEP:WHAT: Parks the tid with the semaphore-queue reason.
    // CEP:WHY: Ticket CEP-98's blocking integration is defined by consuming the queued-acquire result; the dedicated method encodes that branch as a typed entry point while sharing park's single transition.
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter or QueueFull as for park, with the registry unchanged; no panic.
    // CEP:ASSUMES: Called on the Ok(false) branch of Semaphore::acquire; the semaphore's own queue is the wake authority.
    // CEP:COST: O(count) duplicate scan plus O(1) write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_semaphore_integration_protocol.
    // CEP:SECURITY: No authority carried; the record only names the wake family.
    pub fn park_semaphore_queued(&mut self, tid: u64) -> Result<(), SyncError> {
        self.park(tid, ParkedOn::semaphore_queued())
    }

    /// Applies the blocked->runnable transition for `tid`.
    ///
    /// Removes the blocked record (compacting the live window so the
    /// arrival order of the remaining threads is preserved) and returns
    /// the reason it was parked on. Fails closed with
    /// `SyncError::NotHeld` when the tid is not blocked (an unpark of a
    /// runnable thread is a scheduler bug, refused rather than ignored);
    /// the registry is unchanged on the refusal.
    // CEP:ID: CS-a150
    // CEP:WHAT: Applies the blocked->runnable transition: removes the tid's record with order-preserving compaction and returns its park reason, refusing an unblocked tid transactionally.
    // CEP:WHY: design.md 3.4/14.2 blocked/wakeup transitions with a declared linearization point; returning the reason lets the wake side verify the wake family (a semaphore handoff wake must find a SemaphoreQueue record), and the NotHeld refusal keeps a stray unpark from silently masking a lost-wakeup bug.
    // CEP:STATUS: complete
    // CEP:FAILURE: NotHeld for a tid that is not blocked; registry unchanged; no panic (the compaction runs only after a live index is found, so every slot access is in the live ring).
    // CEP:ASSUMES: Single-owner model; the removal is one linearized transition inside the port's runqueue critical section (ticket CEP-96).
    // CEP:COST: O(count) scan plus O(count) compaction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_unpark_order_and_not_held, test_blocking_transactionality.
    // CEP:SECURITY: TM-2: only the named tid's record is removed; no other thread's blocked state is observable or mutable through this call.
    pub fn unpark(&mut self, tid: u64) -> Result<ParkedOn, SyncError> {
        let live = self.live_index(tid);
        let index = match live {
            Some(found) => found,
            None => return Err(SyncError::NotHeld),
        };
        let removed = self.storage[self.wrap(self.head + index)];
        let mut shift = index;
        while shift + 1 < self.count {
            let from = self.wrap(self.head + shift + 1);
            let to = self.wrap(self.head + shift);
            self.storage[to] = self.storage[from];
            shift += 1;
        }
        self.count -= 1;
        Ok(removed.on)
    }

    /// Unparks every blocked thread in FIFO arrival order, writing their
    /// ids into the caller's buffer and returning the count woken.
    ///
    /// The buffer must have room for every currently blocked thread,
    /// otherwise the operation fails closed with
    /// `SyncError::InvalidArgument` and wakes nothing: a truncated wake
    /// set would silently strand blocked threads.
    // CEP:WHAT: Unparks every blocked thread in arrival order into a caller buffer sized for the full blocked set, refusing undersized buffers without mutation.
    // CEP:WHY: Bulk wakes (barrier releases, broadcast-class signals) need the FIFO-order drain with the same no-truncation discipline wake_n and broadcast enforce; the arrival order is the registry's fairness witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument when woken.len() < the blocked count, with the registry unchanged; no panic.
    // CEP:ASSUMES: Single-owner model; the drain is one linearized sequence of removals inside the port's runqueue critical section.
    // CEP:COST: O(count).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_unpark_order_and_not_held.
    // CEP:SECURITY: TM-2: the woken set is exactly the blocked set in arrival order; no thread is skipped, duplicated, or fabricated.
    pub fn wake_all(&mut self, woken: &mut [u64]) -> Result<usize, SyncError> {
        if woken.len() < self.count {
            return Err(SyncError::InvalidArgument);
        }
        let mut index = 0;
        while index < self.count {
            woken[index] = self.storage[self.wrap(self.head + index)].tid;
            index += 1;
        }
        let woken_count = self.count;
        self.count = 0;
        self.head = 0;
        Ok(woken_count)
    }

    /// The park reason for `tid`, or `None` when the thread is not
    /// blocked.
    // CEP:WHAT: Returns the tid's park reason if blocked.
    // CEP:WHY: The wake side's verification input (which wake family this thread belongs to); observation without mutation, and the duplicate check's working set.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Only the live ring is scanned.
    // CEP:COST: O(count).
    // CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
    // CEP:SECURITY: Reveals only the queried tid's own record.
    pub fn blocked_on(&self, tid: u64) -> Option<ParkedOn> {
        let live = self.live_index(tid)?;
        Some(self.storage[self.wrap(self.head + live)].on)
    }

    /// True when the tid is currently blocked.
    // CEP:WHAT: Reports whether the tid is blocked.
    // CEP:WHY: The runnable/blocked classification (design.md 14.2's state-machine witness); pairs with blocked_on.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Only the live ring is scanned.
    // CEP:COST: O(count).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_duplicate_park_and_capacity.
    // CEP:SECURITY: Reveals only whether the queried tid is blocked.
    pub fn is_blocked(&self, tid: u64) -> bool {
        self.live_index(tid).is_some()
    }

    /// The number of blocked threads.
    // CEP:WHAT: Returns the blocked-thread count.
    // CEP:WHY: Queue-depth observation for wake-policy decisions and the capacity witness; single-sourced from the ring counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when no thread is blocked.
    // CEP:WHAT: Reports whether the registry is empty.
    // CEP:WHY: The empty/nonempty classification; pairs with len (clippy len_without_is_empty contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The registry's capacity: the length of the caller's backing.
    // CEP:WHAT: Returns the registry capacity (backing length).
    // CEP:WHY: Callers sizing wake buffers or asserting capacity exhaustion need the bound; single-sourced from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The backing length is fixed for the registry's lifetime (enforced by the borrow).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_duplicate_park_and_capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.storage.len()
    }

    // CEP:WHAT: Scans the live ring for the tid's live index (offset from head), or None.
    // CEP:WHY: The duplicate check, unpark, and blocked_on share membership over the live window; one private scan keeps the window semantics single-sourced and vacated slots out of the semantics.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate (None when empty).
    // CEP:ASSUMES: The live ring is exactly [head, head+count) modulo capacity; head and count are only mutated by the checked operations.
    // CEP:COST: O(count).
    // CEP:EVIDENCE: cargo test -p civ-sync blocking suite.
    fn live_index(&self, tid: u64) -> Option<usize> {
        let mut index = 0;
        while index < self.count {
            if self.storage[self.wrap(self.head + index)].tid == tid {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    // CEP:WHAT: Wraps one ring position modulo the capacity.
    // CEP:WHY: The wrap arithmetic's single site; count < capacity on every write path keeps the divisor nonzero and the index in range (the degenerate zero-capacity registry never reaches a write).
    // CEP:STATUS: complete
    // CEP:FAILURE: none on every reachable path (count < capacity guarantees a nonzero divisor; the zero-capacity registry refuses parks before any wrap call site that would divide).
    // CEP:ASSUMES: self.storage.len() > 0 whenever a wrap result is used (enforced by park's capacity guard; live_index and blocked reads run only when count > 0, which implies capacity > 0).
    // CEP:COST: O(1); one modulo.
    // CEP:EVIDENCE: cargo test -p civ-sync test_blocking_unpark_order_and_not_held.
    fn wrap(&self, position: usize) -> usize {
        position % self.storage.len()
    }
}
