// CEP:FILE: source/kernel/civ-sync/src/futex.rs
// CEP:WHAT: The futex-like wait/wake model (design.md 3.5.6 CIV_FUTEX, ticket CEP-98): a FIFO waiter queue over caller-provided backing keyed to one caller-owned atomic u32 word, with the compare-and-sleep contract modeled as one linearized transition (enqueue only when the word still equals the expected value), wake-one, bounded wake-n, and wake-all.
// CEP:WHY: design.md 3.5.6 mandates the futex-like interface with "an atomic compare-and-block operation or equivalent protocol that prevents a lost wakeup between checking the user-space word and entering the kernel wait queue"; the state-machine content of that protocol (which compare result queues, which order waiters wake in, and which refusals are typed) is exactly what this model pins before the kernel port pays for real cross-CPU interleaving and park/unpark (ticket CEP-96 residual, recorded in the ledger).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: wait returns Ok(false) on a value mismatch (the compare half: no park, predicate re-check required) and Err(DuplicateWaiter/QueueFull) on the enqueue half; wake_n returns InvalidArgument for an undersized caller buffer; wake_all returns InvalidArgument for a buffer smaller than the queued count; every error leaves the word and the queue unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's compare-and-sleep realization is the futex-bucket protocol: the kernel takes the bucket's spinlock, re-reads the user word with an Acquire load, enqueues the waiter (plain stores under the bucket lock), and releases the bucket lock — the bucket lock, not any single instruction, is what makes compare-and-enqueue atomic and closes the lost-wakeup window (design.md 3.5.6's "or equivalent protocol"; the LOCK CMPXCHG/XCHG choice for the bucket lock and the acquire load are recorded here for ticket CEP-96; the instruction sequence itself is the port). The word is a caller-owned 32-bit value (the CIV_FUTEX word width and 4-byte alignment; shared/private semantics, address validation, and unmapped-mapping behavior are ABI decisions at the port). One Futex object is bound to exactly one word by calling discipline (the address-keyed bucket table is the port's lookup layer; the model needs no keying because the association is a constructor-time decision). The waiter backing is caller-owned and exclusively borrowed. The model has NO real blocking: wait's Ok(true) means "queued; park per the caller's blocking policy" — the actual sleep is hardware scheduling and the scheduler's park path (see blocking.rs and ticket CEP-96's remaining scope, ticketed as the residual in the CEP-98 ledger row). Timed wait, requeue, priority-inheritance, robust owner-death, and cancellation cleanup (design.md 3.5.6's optional ops) are not modeled and are recorded as port-scope residuals in the ledger row.
// CEP:COST: wait O(queued) duplicate scan plus O(1) compare; wake_one O(1); wake_n O(n); wake_all O(queued); accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/futex_tests.rs; registry entries CS-a151..CS-a153.
// CEP:SECURITY: Waiter ids and the word value are untrusted (threat model TM-2): a mismatched compare never queues (the waiter cannot force a sleep on a stale predicate), a duplicate id cannot double-queue (one wake per waiter), and capacity exhaustion is a typed refusal rather than a silent overwrite of a queued waiter.

//! Futex-like compare-and-sleep over a caller-owned atomic word.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::error::SyncError;
use crate::wait_queue::WaitQueue;

/// The futex-like wait queue for one caller-owned 32-bit word.
///
/// # The compare-and-sleep contract (design.md 3.5.6)
///
/// `wait(word, expected, waiter)` is ONE linearized transition with two
/// arms:
///
/// * **compare mismatch** (`word != expected`): nothing queues; the
///   result is `Ok(false)`. The caller must re-evaluate its predicate
///   before deciding to sleep — this arm is the anti-lost-wakeup half:
///   a value that changed between the caller's predicate check and its
///   wait call is detected here, not slept past.
/// * **compare match** (`word == expected`): the waiter joins the FIFO
///   queue and the result is `Ok(true)`: the caller's blocking policy
///   parks it. A later `wake_one`/`wake_n`/`wake_all` dequeues it and
///   the returned id is the scheduler-side unpark input (blocking.rs).
///
/// The model linearizes the compare and the enqueue into one call
/// because the model is single-owner (no interleaving exists to race
/// with). The port realizes the same atomicity with the futex-bucket
/// protocol recorded in the file CEP:ASSUMES: bucket lock held, word
/// re-read with an Acquire load, waiter enqueued, bucket lock released.
/// That protocol — not a single atomic instruction — is what design.md
/// 3.5.6 requires ("an atomic compare-and-block operation or equivalent
/// protocol").
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `wait` mismatch arm: the word read itself (no state changes).
/// * `wait` match arm: the waiter's entry into the FIFO (the tail write
///   plus count increment). Mapping: plain stores under the port's
///   bucket lock.
/// * `wake_one`/`wake_n`/`wake_all`: the FIFO-front dequeue (the head
///   advance plus count decrement). Mapping: plain stores under the
///   port's bucket lock; the woken thread's re-check of its predicate is
///   an Acquire read paired with the waker's bucket-lock release.
///
/// # Model boundary
///
/// This type models queue membership, compare classification, and wake
/// order. Real blocking (the sleep), the bucket table, address
/// validation, timeouts, requeue, PI, and robust handling are the kernel
/// port's scope (ticket CEP-96; the residuals are ticketed in the CEP-98
/// ledger row).
// CEP:WHAT: The futex-like primitive: FIFO waiter queue over caller backing with the compare-and-sleep contract as one linearized transition and wake-one/wake-n/wake-all drains.
// CEP:WHY: design.md 3.5.6 requires the futex-like interface and its anti-lost-wakeup compare-and-block protocol; modeling the contract's state-machine content (mismatch never queues, match queues FIFO, wake returns the exact unpark ids) makes the protocol provable before the port implements the bucket locking and real sleeping.
// CEP:STATUS: complete
// CEP:FAILURE: Ok(false) on compare mismatch with the queue unchanged; DuplicateWaiter and QueueFull on the enqueue arm with the queue unchanged; InvalidArgument for undersized wake buffers with the queue unchanged; no panic.
// CEP:ASSUMES: Caller-owned 32-bit word (width and alignment per the CIV_FUTEX ABI; shared/private and address semantics are port scope); one word per Futex object by calling discipline; caller-owned waiter backing; no real blocking in the model (the park is the caller's policy, the sleep is hardware scheduling — ticket CEP-96 residual, ledger-recorded).
// CEP:COST: wait O(queued) duplicate scan; wakes O(n); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/futex_tests.rs.
// CEP:SECURITY: TM-2: untrusted ids cannot double-queue, a stale predicate cannot force a sleep, and no queued waiter is silently dropped on capacity exhaustion.
#[derive(Debug)]
pub struct Futex<'a> {
    waiters: WaitQueue<'a>,
}

impl<'a> Futex<'a> {
    /// Constructs the futex-like queue over the caller's waiter backing.
    // CEP:WHAT: Constructs the empty futex waiter queue over caller-provided backing.
    // CEP:WHY: Caller-provided backing keeps the crate allocation-free and the wait capacity an explicit caller decision (Law 1); the word is not bound into the object (it stays caller-owned and is passed per call, modeling the user-space word's ownership exactly).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (a zero-length backing yields a futex whose match-arm waits fail QueueFull, a legal degenerate object).
    // CEP:ASSUMES: The caller owns the backing exclusively for the futex's lifetime and uses this object for exactly one word.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync futex suite.
    // CEP:SECURITY: Backing contents are untrusted and only the live ring is ever read.
    #[inline]
    pub fn new(waiter_backing: &'a mut [u64]) -> Self {
        Self {
            waiters: WaitQueue::new(waiter_backing),
        }
    }

    /// Applies the compare-and-sleep transition against the caller's
    /// word.
    ///
    /// `Ok(false)`: the word does not equal `expected` — nothing queued,
    /// the caller re-evaluates its predicate before any sleep (the
    /// anti-lost-wakeup arm). `Ok(true)`: the word matched and `waiter`
    /// is queued at the FIFO tail — the caller's blocking policy parks
    /// it, and a later wake returns this id to the scheduler side.
    /// Enqueue refusals (`SyncError::DuplicateWaiter`,
    /// `SyncError::QueueFull`) leave the queue unchanged.
    // CEP:ID: CS-a151
    // CEP:WHAT: Applies the compare-and-sleep: reads the caller's atomic word, returns Ok(false) without queueing on a mismatch (the predicate re-check arm), or enqueues the waiter at the FIFO tail returning Ok(true) on a match, with transactional enqueue refusals.
    // CEP:WHY: design.md 3.5.6's blocking-path mandate ("prevents a lost wakeup between checking the user-space word and entering the kernel wait queue"); classifying the mismatch as a non-error non-sleep result keeps the protocol honest (sleeping on a stale predicate is the lost wakeup) while the FIFO enqueue half makes the wake side's order a property, both pinned before the port's bucket-lock realization.
    // CEP:STATUS: complete
    // CEP:FAILURE: Ok(false) on mismatch with the queue unchanged; DuplicateWaiter for an already-queued waiter and QueueFull on backing exhaustion, both with the queue unchanged; no panic.
    // CEP:ASSUMES: The word is caller-owned and 32-bit; the model's read is Relaxed because the single-owner model has no interleaving (the port's bucket-locked Acquire re-read is recorded in the file CEP:PORT-ORDERING for ticket CEP-96); blocking on Ok(true) is the caller's policy, the actual sleep is the port residual.
    // CEP:COST: O(queued) duplicate scan on the match arm; O(1) on the mismatch arm.
    // CEP:EVIDENCE: cargo test -p civ-sync test_futex_compare_and_sleep_contract, test_futex_wake_order_and_bounds.
    // CEP:SECURITY: TM-2: the waiter cannot force a queue entry against a changed predicate; the mismatch arm leaks no queue state.
    pub fn wait(
        &mut self,
        word: &AtomicU32,
        expected: u32,
        waiter: u64,
    ) -> Result<bool, SyncError> {
        if word.load(Ordering::Relaxed) != expected {
            return Ok(false);
        }
        self.waiters.push(waiter)?;
        Ok(true)
    }

    /// Wakes exactly the FIFO-front waiter, returning its id, or `None`
    /// when no waiter is queued (a wake with no waiter is not an error:
    /// the fast path's word store already did the work).
    // CEP:ID: CS-a152
    // CEP:WHAT: Wakes exactly one waiter: dequeues and returns the FIFO-front id, or None on an empty queue, with no other state touched.
    // CEP:WHY: design.md 3.5.6's required "wake one waiter" op; the returned id is the scheduler-side unpark input (blocking.rs), so the wake and the unblock stay one-to-one, and None-on-empty keeps the operation total over the legal empty queue.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Ok(None) for the empty queue (not an error; a racing waker that finds the queue empty has nothing to do).
    // CEP:ASSUMES: The dequeue is one linearized transition under the port's bucket lock (ticket CEP-96).
    // CEP:COST: O(1); one queue pop.
    // CEP:EVIDENCE: cargo test -p civ-sync test_futex_wake_order_and_bounds.
    // CEP:SECURITY: The woken id is exactly the FIFO-front waiter, never skipped, duplicated, or fabricated.
    pub fn wake_one(&mut self) -> Result<Option<u64>, SyncError> {
        Ok(self.waiters.pop_front())
    }

    /// Wakes up to `n` waiters in FIFO order, writing their ids into the
    /// caller's buffer front and returning the number woken.
    ///
    /// The buffer must have room for `n` entries, otherwise the
    /// operation fails closed with `SyncError::InvalidArgument` and
    /// wakes nothing. Fewer waiters than `n` is not an error: the queue
    /// drains and the smaller count is returned.
    // CEP:WHAT: Wakes up to n waiters in FIFO order into a caller buffer sized for at least n, returning the exact woken count and refusing undersized buffers without mutation.
    // CEP:WHY: design.md 3.5.6's required "wake a bounded number of waiters" op; the bounded multi-pop needs the same typed truncation refusal as the wait queue's wake_n (a dropped waiter is a lost wakeup) and shares the queue's drain so the order cannot drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument when woken.len() < n and wakes nothing; Ok(k) with k = min(n, queued) otherwise; no panic.
    // CEP:ASSUMES: The drain is one linearized sequence of head advances under the port's bucket lock (ticket CEP-96).
    // CEP:COST: O(n).
    // CEP:EVIDENCE: cargo test -p civ-sync test_futex_wake_order_and_bounds.
    // CEP:SECURITY: The woken ids are exactly the FIFO-front n of the live ring.
    pub fn wake_n(&mut self, n: usize, woken: &mut [u64]) -> Result<usize, SyncError> {
        self.waiters.wake_n(n, woken)
    }

    /// Wakes every queued waiter in FIFO order, writing their ids into
    /// the caller's buffer and returning the count.
    ///
    /// The buffer must have room for every currently queued waiter,
    /// otherwise the operation fails closed with
    /// `SyncError::InvalidArgument` and wakes nothing.
    // CEP:ID: CS-a153
    // CEP:WHAT: Wakes every queued waiter in FIFO order into a caller buffer sized for the full queue, refusing undersized buffers without mutation.
    // CEP:WHY: design.md 3.5.6's required "wake all waiters" op (broadcast); the full-drain form needs the no-truncation refusal so a caller cannot strand part of the queue by sizing the buffer short, and FIFO order is the fairness witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument when woken.len() < the queued count and wakes nothing; no panic.
    // CEP:ASSUMES: The drain is one linearized sequence of head advances under the port's bucket lock (ticket CEP-96).
    // CEP:COST: O(queued).
    // CEP:EVIDENCE: cargo test -p civ-sync test_futex_wake_order_and_bounds.
    // CEP:SECURITY: The woken set is exactly the queued set in arrival order; no waiter is skipped, duplicated, or fabricated.
    pub fn wake_all(&mut self, woken: &mut [u64]) -> Result<usize, SyncError> {
        let queued = self.waiters.len();
        if woken.len() < queued {
            return Err(SyncError::InvalidArgument);
        }
        self.waiters.wake_n(queued, woken)
    }

    /// The number of waiters currently queued.
    // CEP:WHAT: Returns the queued-waiter count.
    // CEP:WHY: Queue-depth observation; pairs with the wake ops so callers can size buffers before the drain.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync futex suite.
    #[inline]
    pub const fn queued(&self) -> usize {
        self.waiters.len()
    }

    /// True when the waiter id is currently queued.
    // CEP:WHAT: Reports whether one waiter id is queued in the live ring.
    // CEP:WHY: Membership observation for the duplicate-protocol's caller side (a waiter about to re-wait can check it is not already queued); delegates to the queue's live-ring scan.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Only the live ring is scanned.
    // CEP:COST: O(queued).
    // CEP:EVIDENCE: cargo test -p civ-sync test_futex_compare_and_sleep_contract.
    // CEP:SECURITY: Reveals only the queried id's own membership.
    #[inline]
    pub fn contains(&self, waiter: u64) -> bool {
        self.waiters.contains(waiter)
    }
}
