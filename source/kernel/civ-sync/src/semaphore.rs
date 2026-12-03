// CEP:FILE: source/kernel/civ-sync/src/semaphore.rs
// CEP:WHAT: The semaphore state machine (design.md 3.5 semaphores): an i32 permit count bounded to [0, SEM_MAX] with a FIFO wait queue, counting acquire, and direct-handoff release.
// CEP:WHY: design.md 3.5 requires semaphores with a declared linearization point and memory-ordering semantics; the direct-handoff release (a waiter receives the permit without it passing through the counter) is what keeps the model free of the classic lost-permit wakeup race, and the FIFO queue keeps wakeup order fair.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new returns InvalidArgument for an initial count outside [0, SEM_MAX]; acquire returns QueueFull or DuplicateWaiter; release returns SemaphoreMax at the count ceiling; every error leaves count and queue unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's count realization is LOCK INC/LOCK XADD with Ordering::Release on the up-path and Ordering::Acquire on the successful down-path (ticket CEP-96; decided, recorded here; the instruction sequence itself is the port). SEM_MAX is i32::MAX (the full non-negative i32 range, the widest bound the count field can hold); waiter ids are opaque u64 values; the model is single-owner and deterministic (real atomic counting, retry loops, and park/unpark are the kernel port's scope, ticket CEP-96); the wait-queue backing is caller-owned and exclusively borrowed.
// CEP:COST: acquire and release O(1) plus the queue's O(waiters) duplicate scan on the enqueue path; accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/sync_tests.rs; Kani proof proof_semaphore_bounds; registry entry CS-b25.
// CEP:SECURITY: The count is the permit authority (threat model TM-2): untrusted initial counts outside the declared range are refused at construction, the count can never exceed SEM_MAX or go below zero, and a waiter id cannot double-register.

//! Semaphore state machine with FIFO waiting.

use crate::error::SyncError;
use crate::wait_queue::WaitQueue;

/// The permit-count ceiling: the count is bounded to `[0, SEM_MAX]`.
///
/// `SEM_MAX` is `i32::MAX` (2^31 - 1): the widest bound the `i32` count
/// field can represent, so the model's ceiling is exactly the field's
/// capacity rather than an arbitrary tuning knob. `release` fails closed
/// with `SyncError::SemaphoreMax` at the ceiling instead of overflowing.
// CEP:WHAT: The named permit-count ceiling constant (i32::MAX) for the semaphore state machine.
// CEP:WHY: Standards Law 7 bans unnamed hard-coded assumptions; the count bound must be a named, justified constant, and pinning it to the field's full range makes the model's bound the honest widest one.
// CEP:STATUS: complete
// CEP:FAILURE: none; the constant is data. Reaching the ceiling at runtime is SyncError::SemaphoreMax.
// CEP:ASSUMES: A single semaphore never holds more than 2^31 - 1 permits; a caller needing more has a counting bug.
// CEP:COST: O(1) comparison against a constant.
// CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff; Kani proof proof_semaphore_bounds.
// CEP:SECURITY: The checked increment against SEM_MAX keeps the count from wrapping into a negative (permit-forging) value.
pub const SEM_MAX: i32 = i32::MAX;

/// The semaphore: a permit count plus a FIFO wait queue over
/// caller-provided backing.
///
/// # State and transitions
///
/// * `acquire(waiter)`: when `count > 0`, the count is decremented and
///   the caller holds a permit (`Ok(true)`). When `count == 0`, the
///   waiter is enqueued at the FIFO tail (`Ok(false)`: the caller's
///   blocking policy parks it; a later `release` hands the permit
///   directly to the front waiter). Enqueue failures
///   (`SyncError::QueueFull`, `SyncError::DuplicateWaiter`) are
///   transactional.
/// * `release()`: when a waiter is queued, the FIFO-front waiter is
///   dequeued and receives the permit directly, count unchanged
///   (`Ok(Some(tid))`). Otherwise the count is incremented
///   (`Ok(None)`), refusing with `SyncError::SemaphoreMax` at `SEM_MAX`.
///
/// Invariants (proved by harness CS-b25 over bounded symbolic operation
/// sequences):
///
/// 1. `0 <= count <= SEM_MAX` after every operation: acquire decrements
///    only above zero, release increments only below the ceiling.
/// 2. A queued waiter implies `count == 0`: acquire enqueues only at
///    zero and release drains the queue before counting, so no permit
///    can sit unclaimed while a thread sleeps (the no-lost-permit
///    invariant).
/// 3. Wakeup order is FIFO: the handoff always takes the queue's front.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `acquire` with `count > 0`: the linearization point is the count
///   decrement. Intended x86-64 mapping: `LOCK CMPXCHG` on the count
///   word (compare `count > 0`, store `count - 1`) in a retry loop; the
///   loop is the port's scope (ticket CEP-96). Modeled memory-ordering
///   contract: Acquire on the successful decrement (the acquiring
///   thread's subsequent accesses observe everything before the paired
///   release).
/// * `acquire` with `count == 0`: the linearization point is the
///   waiter's entry into the FIFO queue (plain stores under the queue's
///   guarding critical section in the port).
/// * `release` with a waiter: the linearization point is the direct
///   handoff: the dequeue of the FIFO-front waiter, count unchanged.
///   The permit transfers from releaser to waiter without passing
///   through the counter, so no permit can be lost or observed twice.
/// * `release` without a waiter: the linearization point is the count
///   increment. Intended x86-64 mapping: `LOCK INC` (or `LOCK XADD`
///   where the old value is consumed) guarded by the `SEM_MAX` check.
///   Modeled contract: Release (the release's prior writes happen-before
///   the acquirer's successful decrement observation).
///
/// # Model boundary
///
/// This type models the counting state machine and queue semantics.
/// Real atomic counting, retry loops, priority inheritance, and
/// park/unpark are the kernel port's scope (ticket CEP-96).
// CEP:WHAT: The semaphore state machine: bounded i32 permit count with FIFO wait queue, counting acquire, and direct-handoff release.
// CEP:WHY: design.md 3.5 semaphores with the mandated linearization-point declaration; direct handoff removes the permit-loss window between counting and waking, and the FIFO queue makes the wakeup order a provable property (harness CS-b25).
// CEP:STATUS: complete
// CEP:FAILURE: InvalidArgument at construction for out-of-range counts; QueueFull and DuplicateWaiter on the enqueue path; SemaphoreMax at the count ceiling; all failures leave count and queue unchanged; no panic (all arithmetic is guarded).
// CEP:ASSUMES: SEM_MAX is i32::MAX; opaque u64 waiter ids; single-owner deterministic model (realization is port scope, ticket CEP-96); caller-owned exclusively-borrowed wait backing.
// CEP:COST: acquire and release O(1) plus the enqueue path's O(waiters) duplicate scan; all allocation-free.
// CEP:EVIDENCE: unit tests in tests/sync_tests.rs; Kani proof proof_semaphore_bounds (CS-b25).
// CEP:SECURITY: TM-2: untrusted initial counts fail closed at construction; the count is always inside the declared range; no waiter can double-register.
#[derive(Debug)]
pub struct Semaphore<'a> {
    count: i32,
    waiters: WaitQueue<'a>,
}

impl<'a> Semaphore<'a> {
    /// Constructs the semaphore with an initial permit count over the
    /// caller's wait backing.
    ///
    /// The initial count must lie in `[0, SEM_MAX]`; every negative value
    /// is refused with `SyncError::InvalidArgument`. The upper bound is
    /// structural rather than checked: `SEM_MAX` is `i32::MAX`, so a
    /// larger value is not representable in the count field at all; the
    /// `release` path is where the ceiling becomes a typed refusal
    /// (reaching `SEM_MAX` incrementally is reachable and refused).
    // CEP:WHAT: Constructs a semaphore with a validated initial count over caller-provided wait backing.
    // CEP:WHY: design.md 3.5 semaphore creation; untrusted initial counts are the first fail-closed boundary (TM-2), and caller backing keeps the wait capacity an explicit caller decision.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for every negative initial count; no state exists on error. The upper bound needs no runtime check because SEM_MAX is the i32 field's own maximum (unrepresentable inputs cannot occur); clippy's absurd_extreme_comparisons is the mechanical witness of that argument.
    // CEP:ASSUMES: The caller owns the backing exclusively for the semaphore's lifetime.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff.
    // CEP:SECURITY: A negative initial count would forge permits out of nothing; construction refuses every negative value and the count field cannot hold a value above SEM_MAX.
    pub fn new(initial: i32, backing: &'a mut [u64]) -> Result<Self, SyncError> {
        if initial < 0 {
            return Err(SyncError::InvalidArgument);
        }
        Ok(Self {
            count: initial,
            waiters: WaitQueue::new(backing),
        })
    }

    /// Applies the acquire transition for `waiter`.
    ///
    /// `Ok(true)`: a permit was taken (count decremented; linearization
    /// point). `Ok(false)`: the count was zero and the waiter is now
    /// queued at the FIFO tail; the caller's blocking policy decides
    /// what to do with a queued acquire (the model does not block).
    /// Enqueue refusals (`SyncError::QueueFull`,
    /// `SyncError::DuplicateWaiter`) leave the semaphore unchanged.
    // CEP:ID: CS-a79
    // CEP:WHAT: Applies the acquire transition: decrements the count when positive, otherwise enqueues the waiter at the FIFO tail, with transactional typed refusals on the enqueue path.
    // CEP:WHY: design.md 3.5 semaphore acquisition with the mandated linearization-point declaration; the boolean result separates "permit held" from "queued for a permit" so the caller's blocking policy (outside the model) has an exact input.
    // CEP:STATUS: complete
    // CEP:FAILURE: QueueFull when the wait backing is exhausted and DuplicateWaiter when the id is already queued, both with count and queue unchanged; no panic (the guarded decrement cannot underflow).
    // CEP:ASSUMES: Waiter is an opaque u64 thread id; blocking on Ok(false) is the caller's policy; the LOCK CMPXCHG realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1) on the counting path; O(waiters) duplicate scan on the enqueue path.
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff, test_transactionality_matrix; Kani proof proof_semaphore_bounds.
    // CEP:SECURITY: The count-then-queue split preserves the no-lost-permit invariant: a permit is either counted or owned by exactly one dequeued waiter, never both and never neither.
    pub fn acquire(&mut self, waiter: u64) -> Result<bool, SyncError> {
        if self.count > 0 {
            self.count -= 1;
            return Ok(true);
        }
        self.waiters.push(waiter)?;
        Ok(false)
    }

    /// Applies the release transition.
    ///
    /// When a waiter is queued, the FIFO-front waiter receives the permit
    /// directly: the queue's front is dequeued, the count stays at zero,
    /// and the woken id is returned (`Ok(Some(tid))`). Otherwise the
    /// count is incremented (`Ok(None)`), refusing with
    /// `SyncError::SemaphoreMax` at the `SEM_MAX` ceiling with the state
    /// unchanged.
    // CEP:ID: CS-a80
    // CEP:WHAT: Applies the release transition: direct handoff to the FIFO-front waiter when one is queued, otherwise a guarded count increment refusing at the SEM_MAX ceiling.
    // CEP:WHY: design.md 3.5 semaphore release with the mandated linearization-point declaration; the direct handoff is the linearization that removes the lost-permit race (the permit never sits unclaimed while a waiter sleeps), and the ceiling check keeps the count inside the declared range.
    // CEP:STATUS: complete
    // CEP:FAILURE: SemaphoreMax when the count is already at SEM_MAX and no waiter can take the permit; state unchanged on error; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: The LOCK INC/LOCK XADD realization and the Release ordering are the port scope (ticket CEP-96).
    // CEP:COST: O(1); one queue pop or one guarded increment.
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff, test_transactionality_matrix; Kani proof proof_semaphore_bounds.
    // CEP:SECURITY: TM-2: the release path cannot fabricate permits (ceiling refusal) and cannot skip the FIFO order (handoff always takes the front).
    pub fn release(&mut self) -> Result<Option<u64>, SyncError> {
        if let Some(waiter) = self.waiters.pop_front() {
            return Ok(Some(waiter));
        }
        if self.count == SEM_MAX {
            return Err(SyncError::SemaphoreMax);
        }
        self.count += 1;
        Ok(None)
    }

    /// The current permit count, always in `[0, SEM_MAX]`.
    // CEP:WHAT: Returns the current permit count.
    // CEP:WHY: Count observation for tests and invariant witnesses; the count is the permit authority so its range is part of the API contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 0 <= count <= SEM_MAX holds (enforced by the checked transitions).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff; Kani proof proof_semaphore_bounds.
    #[inline]
    pub const fn count(&self) -> i32 {
        self.count
    }

    /// The number of waiters currently queued (nonzero only while the
    /// count is zero).
    // CEP:WHAT: Returns the count of queued waiters.
    // CEP:WHY: Queue-depth observation; pairs with count to witness the no-lost-permit invariant (waiters imply count zero).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 2 (queued implies count == 0) holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff; Kani proof proof_semaphore_bounds.
    #[inline]
    pub const fn waiting(&self) -> usize {
        self.waiters.len()
    }

    /// The wait queue's capacity: the length of the caller's backing.
    // CEP:WHAT: Returns the wait queue's capacity.
    // CEP:WHY: Callers asserting capacity exhaustion need the bound; single-sourced from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The backing length is fixed for the semaphore's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.waiters.capacity()
    }
}
