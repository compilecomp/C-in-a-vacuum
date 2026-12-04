// CEP:FILE: source/kernel/civ-sync/src/wait_queue.rs
// CEP:WHAT: The FIFO wait queue model (design.md 3.5 wait queues): a bounded ring of opaque u64 thread ids over caller-provided backing, with duplicate-refusing push, FIFO pop, live-ring membership, bounded wake_n, and transactional capacity failure.
// CEP:WHY: design.md 3.5 requires wait queues as the blocking backbone of mutexes, condition variables, semaphores, and the CEP-98 barrier's arrival accounting; modeling the queue semantics deterministically (single owner, no atomics of its own) lets the FIFO and capacity contracts be proved before the kernel port embeds the queue inside real critical sections (ticket CEP-96 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: push returns DuplicateWaiter for an id already queued and QueueFull when the backing is exhausted; wake_n returns InvalidArgument when the caller buffer cannot hold the requested count; pop_front returns None when empty; all failures leave the queue unchanged; no panic on any input.
// CEP:ASSUMES: The backing slice is caller-owned and exclusively borrowed for the queue's lifetime (enforced by &mut); a zero-length backing is a legal degenerate queue that accepts no pushes; ring arithmetic stays within usize because a real slice's length is far below usize::MAX/2 (backing.len() <= isize::MAX bytes); the queue is single-owner, so no atomic instruction guards it in the model (the port scopes the enclosing critical section, ticket CEP-96).
// CEP:COST: push O(count) for the duplicate scan plus O(1) for the write; pop_front, take-based wake, len, is_empty, capacity O(1); wake_n O(n); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/sync_tests.rs; Kani proof proof_wait_queue_fifo_wake; registry entry CS-b24.
// CEP:SECURITY: Thread ids are untrusted opaque values (threat model TM-2): a duplicate id cannot double-register (one wake per waiter), and capacity exhaustion is a typed refusal, never a silent drop or overwrite of a queued waiter.

//! FIFO wait queue over caller-provided backing.

use crate::error::SyncError;

/// The FIFO wait queue: a bounded ring of opaque thread ids over a
/// caller-provided backing store.
///
/// # State
///
/// `storage` is the caller's backing (capacity is its length), `head` is
/// the ring index of the oldest waiter, and `count` is the number of
/// queued ids. Invariants (proved by harness CS-b24 over bounded symbolic
/// operation sequences):
///
/// 1. `count <= capacity` at all times: `push` refuses with
///    `SyncError::QueueFull` when the ring is full.
/// 2. No id is queued twice: `push` scans the live ring and refuses with
///    `SyncError::DuplicateWaiter`.
/// 3. FIFO order: ids leave the queue in exactly the order they entered;
///    `head` advances by one per pop, wrapping at the capacity.
/// 4. Every operation is transactional: on any error the ring contents,
///    `head`, and `count` are unchanged.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// The wait queue is a passive data structure guarded by its owning
/// primitive's lock; in the model every operation is one linearized
/// transition and no atomic instruction of its own is required:
///
/// * `push`: the linearization point is the write of the id into the tail
///   slot together with the `count` increment. Intended x86-64 mapping:
///   plain stores inside the owning primitive's critical section (the
///   LOCK-prefixed operation of the owning lock provides the ordering;
///   ticket CEP-96).
/// * `pop_front` / `wake_n`: the linearization point is the `head`
///   advance together with the `count` decrement. Intended x86-64
///   mapping: plain loads and stores inside the owning primitive's
///   critical section.
///
/// # Model boundary
///
/// This type models queue membership and order deterministically.
/// Cross-CPU queue locking, lock-free queue algorithms, and the
/// integration with real blocking (park/unpark) are the kernel port's
/// scope (ticket CEP-96).
// CEP:WHAT: The bounded FIFO ring of opaque thread ids with duplicate-refusing push, FIFO pop, and transactional capacity failure.
// CEP:WHY: design.md 3.5 wait queues; the duplicate refusal keeps one wake per waiter (no double-wake) and the capacity refusal keeps the caller's backing authoritative, both fail-closed per the CIV-REQ-004 concurrency-invariant discipline.
// CEP:STATUS: complete
// CEP:FAILURE: push returns DuplicateWaiter or QueueFull with state unchanged; wake_n returns InvalidArgument for an undersized caller buffer with state unchanged; pop_front returns None when empty; no panic (ring arithmetic is guarded).
// CEP:ASSUMES: Caller-owned exclusively-borrowed backing; single-owner model (the port scopes the guarding critical section, ticket CEP-96); slice lengths keep ring arithmetic within usize.
// CEP:COST: push O(count); pop O(1); wake_n O(n); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/sync_tests.rs; Kani proof proof_wait_queue_fifo_wake (CS-b24).
// CEP:SECURITY: TM-2: untrusted ids cannot double-register and cannot evict a queued waiter; every refusal is typed and transactional.
#[derive(Debug)]
pub struct WaitQueue<'a> {
    storage: &'a mut [u64],
    head: usize,
    count: usize,
}

impl<'a> WaitQueue<'a> {
    /// Builds the empty queue over the caller's backing store.
    ///
    /// The backing length is the capacity. A zero-length backing is a
    /// legal degenerate queue: it is forever empty and every push fails
    /// with `SyncError::QueueFull`.
    // CEP:WHAT: Constructs the empty wait queue over a caller-provided backing slice.
    // CEP:WHY: Caller-provided backing keeps the crate free of allocation and lets each caller bound its own wait capacity (Law 1 no hidden cost); accepting zero capacity keeps the constructor total while pushes fail closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (the degenerate queue refuses pushes, it does not fail construction).
    // CEP:ASSUMES: The caller owns the backing exclusively for the queue's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1) validation and construction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds, test_wait_queue_fifo_order_and_capacity_exhaustion.
    // CEP:SECURITY: Backing contents are untrusted and never read before being written by push or after being vacated by pop (only the live ring [head, head+count) is ever read).
    #[inline]
    pub fn new(backing: &'a mut [u64]) -> Self {
        Self {
            storage: backing,
            head: 0,
            count: 0,
        }
    }

    /// Appends one thread id at the tail of the FIFO order.
    ///
    /// Fails closed with `SyncError::DuplicateWaiter` when the id is
    /// already queued (a thread must not wait twice on one queue) and
    /// with `SyncError::QueueFull` when the backing is exhausted. The
    /// queue is unchanged on both refusals.
    // CEP:WHAT: Appends a thread id at the FIFO tail, refusing duplicates and capacity exhaustion transactionally.
    // CEP:WHY: design.md 3.5 wait queues; the duplicate refusal preserves the one-wake-per-waiter invariant a condition variable depends on, and the capacity refusal makes the caller's bound authoritative instead of silently overwriting a queued waiter (standards 66 silence is a defect).
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter for an id already in the live ring; QueueFull when count == capacity; state unchanged on both; no panic (the write path runs only when count < capacity, so the modulo divisor is nonzero and the tail index is in range).
    // CEP:ASSUMES: Single-owner model; the write is one linearized transition guarded by the owning primitive in the port (ticket CEP-96).
    // CEP:COST: O(count) duplicate scan plus O(1) write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds, test_wait_queue_fifo_order_and_capacity_exhaustion; Kani proof proof_wait_queue_fifo_wake.
    // CEP:SECURITY: TM-2: an untrusted id cannot evict or shadow a queued waiter; the scan is over the live ring only, so vacated slots never alias.
    pub fn push(&mut self, id: u64) -> Result<(), SyncError> {
        if self.contains_id(id) {
            return Err(SyncError::DuplicateWaiter);
        }
        if self.count == self.storage.len() {
            return Err(SyncError::QueueFull);
        }
        let tail = (self.head + self.count) % self.storage.len();
        self.storage[tail] = id;
        self.count += 1;
        Ok(())
    }

    /// Removes and returns the oldest queued id, or `None` when the
    /// queue is empty.
    // CEP:WHAT: Removes and returns the FIFO-front waiter id, or None when empty.
    // CEP:WHY: Popping is the wake primitive every condition-variable and semaphore handoff consumes; None-on-empty keeps the operation total instead of erroring on a legal state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for the empty queue (not an error).
    // CEP:ASSUMES: Single-owner model; the head advance is one linearized transition guarded by the owning primitive in the port (ticket CEP-96).
    // CEP:COST: O(1); one read, one guarded modulo, two field updates.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_fifo_order_and_capacity_exhaustion; Kani proof proof_wait_queue_fifo_wake.
    // CEP:SECURITY: Only the live ring's head slot is read; vacated entries are never observable.
    pub fn pop_front(&mut self) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        Some(self.take_front())
    }

    /// Wakes up to `n` waiters in FIFO order, writing their ids into the
    /// caller's buffer front and returning the number woken.
    ///
    /// The caller buffer must have room for `n` entries
    /// (`woken.len() >= n`), otherwise the operation fails closed with
    /// `SyncError::InvalidArgument` and wakes nothing: truncating the
    /// wake set silently would drop waiters. Fewer waiters than `n` is
    /// not an error: the queue drains and the smaller count is returned.
    // CEP:ID: CS-a77
    // CEP:WHAT: Drains up to n waiters in FIFO order into a caller buffer sized for at least n, returning the exact woken count and refusing undersized buffers without mutation.
    // CEP:WHY: design.md 3.5 wait queues wake path; waking many waiters (broadcast, thundering-herd drains) needs a bounded multi-pop whose failure is typed, so an undersized buffer can never silently truncate the wake set (a dropped waiter is a lost wakeup).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument when woken.len() < n and wakes nothing (state unchanged); Ok(k) with k = min(n, count) otherwise; no panic.
    // CEP:ASSUMES: Single-owner model; the drain is one linearized sequence of head advances guarded by the owning primitive in the port (ticket CEP-96).
    // CEP:COST: O(n); one ring step per woken waiter.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds, test_wait_queue_fifo_order_and_capacity_exhaustion; Kani proof proof_wait_queue_fifo_wake.
    // CEP:SECURITY: TM-2: the woken ids are exactly the FIFO-front n of the live ring; no waiter is skipped, duplicated, or fabricated.
    pub fn wake_n(&mut self, n: usize, woken: &mut [u64]) -> Result<usize, SyncError> {
        if woken.len() < n {
            return Err(SyncError::InvalidArgument);
        }
        let target = if n < self.count { n } else { self.count };
        let mut index = 0;
        while index < target {
            woken[index] = self.take_front();
            index += 1;
        }
        Ok(index)
    }

    /// True when the id is currently queued in the live ring.
    ///
    /// Membership over the live ring only: vacated slots never alias, so
    /// the answer is exactly "this id is one of the waiters a future pop
    /// or wake will return".
    // CEP:WHAT: Reports whether one id is queued in the live ring.
    // CEP:WHY: The barrier (ticket CEP-98) needs arrival membership to refuse a re-arriving id before it can double-count toward the party threshold; delegating to the private scan keeps the ring's live-window semantics single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate (false when the queue is empty).
    // CEP:ASSUMES: The live ring is exactly [head, head+count) modulo capacity; head and count are only mutated by the checked operations.
    // CEP:COST: O(count); one modulo and one comparison per step.
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness.
    // CEP:SECURITY: Only the live ring is scanned; a caller learns nothing about vacated entries.
    #[inline]
    pub fn contains(&self, id: u64) -> bool {
        self.contains_id(id)
    }

    /// The number of queued waiters.
    // CEP:WHAT: Returns the count of queued waiters.
    // CEP:WHY: Queue-depth observation for callers deciding between wake and enqueue paths; single-sourced from the ring counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync wait-queue suite.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when no waiter is queued.
    // CEP:WHAT: Reports whether the queue is empty.
    // CEP:WHY: The empty/nonempty classification decides the condition-variable signal's wake arm; pairs with len (clippy len_without_is_empty contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync wait-queue suite.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The queue's capacity: the length of the caller's backing.
    // CEP:WHAT: Returns the queue capacity (backing length).
    // CEP:WHY: Callers that size wake buffers or assert capacity exhaustion need the bound; single-sourced from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The backing length is fixed for the queue's lifetime (enforced by the borrow).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.storage.len()
    }

    // CEP:WHAT: Scans the live ring for one id.
    // CEP:WHY: The duplicate-refusal contract needs membership; scanning only the live ring keeps vacated slots out of the semantics and the cost bounded by the queue depth, not the capacity.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate (false when the queue is empty).
    // CEP:ASSUMES: The live ring is exactly [head, head+count) modulo capacity; head and count are only mutated by the checked operations.
    // CEP:COST: O(count); one modulo and one comparison per step.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds; Kani proof proof_wait_queue_fifo_wake.
    fn contains_id(&self, id: u64) -> bool {
        let mut index = 0;
        while index < self.count {
            let slot = (self.head + index) % self.storage.len();
            if self.storage[slot] == id {
                return true;
            }
            index += 1;
        }
        false
    }

    // CEP:WHAT: Removes and returns the FIFO-front id; precondition count >= 1.
    // CEP:WHY: pop_front and wake_n share the head-advance transition; one private core keeps the FIFO step single-sourced, and the precondition (a nonempty queue) is enforced by every caller before the call, which the Kani harness and the duplicate/full guards discharge.
    // CEP:STATUS: complete
    // CEP:FAILURE: none on the precondition path; callers guard count == 0 first, so the modulo divisor is nonzero and the head slot is live.
    // CEP:ASSUMES: count >= 1 (enforced by pop_front's guard and wake_n's target <= count bound).
    // CEP:COST: O(1); one read, one modulo, two field updates.
    // CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_fifo_order_and_capacity_exhaustion; Kani proof proof_wait_queue_fifo_wake.
    fn take_front(&mut self) -> u64 {
        let id = self.storage[self.head];
        self.head = (self.head + 1) % self.storage.len();
        self.count -= 1;
        id
    }
}
