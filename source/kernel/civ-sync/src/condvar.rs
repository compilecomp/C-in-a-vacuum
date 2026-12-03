// CEP:FILE: source/kernel/civ-sync/src/condvar.rs
// CEP:WHAT: The condition-variable model (design.md 3.5 condition variables): a FIFO waiter queue plus a monotonic signal sequence, signal that wakes exactly one waiter, broadcast that drains all waiters, and the sequence protocol that makes lost wakeups detectable.
// CEP:WHY: design.md 3.5 requires condition variables with a declared linearization point and memory-ordering semantics; the signal-sequence counter is what lets a waiter prove no signal slipped past between its predicate check and its registration, so the model can state the lost-wakeup protocol exactly instead of assuming it.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: wait_register returns DuplicateWaiter or QueueFull; signal and broadcast return SequenceOverflow at the u64::MAX sequence ceiling; broadcast returns InvalidArgument for an undersized caller buffer; every error leaves waiters and signal_seq unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's sequence-counter realization is LOCK XADD with Ordering::Release on the notify increment and Ordering::Acquire on the waiter's predicate observation (ticket CEP-96; decided, recorded here; the instruction sequence itself is the port). The waiter backing is caller-owned and exclusively borrowed; the mutex whose predicate the waiters share is outside this type (the caller brackets wait_register with its own mutex, per the documented protocol); the model is single-owner and deterministic (real atomic sequence increments and park/unpark are the kernel port's scope, ticket CEP-96).
// CEP:COST: wait_register O(waiters); signal O(1); broadcast O(waiters); accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/sync_tests.rs and the sequence-ceiling unit test in this file's cfg(test) module; Kani proof proof_condvar_signal_seq_monotonic; registry entry CS-b26.
// CEP:SECURITY: The sequence counter is the wakeup-accounting authority (threat model TM-2): a signal that finds no waiter is still counted, so a caller cannot be silently skipped, and the u64::MAX ceiling fails closed rather than wrapping the accounting.

//! Condition variable model with a lost-wakeup-detection sequence.

use crate::error::SyncError;
use crate::wait_queue::WaitQueue;

/// The condition variable: a FIFO waiter queue plus a monotonic signal
/// sequence counter.
///
/// # Lost-wakeup protocol (the contract `signal_seq` exists for)
///
/// A waiter that wants to sleep on some predicate guarded by a mutex
/// (supplied by the caller; this model owns no mutex) follows:
///
/// 1. Read `seq0 = signal_seq()` and evaluate the predicate while holding
///    the mutex.
/// 2. If the predicate does not hold, call `wait_register(tid)`.
/// 3. Re-read `signal_seq()`. If it differs from `seq0`, a `signal` or
///    `broadcast` linearized after step 1: re-evaluate the predicate and
///    do not block (the wakeup was not lost, it is detected by the
///    sequence change). If it still equals `seq0`, block.
/// 4. A woken waiter (the id returned by `signal`, or one of the ids
///    drained by `broadcast`) re-evaluates the predicate before use:
///    condition variables carry no predicate state.
///
/// The signal side maintains the other half unconditionally: `signal`
/// and `broadcast` increment `signal_seq` on every call, including calls
/// that find no waiter, so step 3 can always detect them.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `signal`: the linearization point is the paired increment of
///   `signal_seq` and dequeue of the front waiter, one transition: the
///   sequence change and the wake are indivisible, which is exactly what
///   makes a signal with no waiter detectable rather than lost. Intended
///   x86-64 mapping: `LOCK XADD` on the sequence word (returning the old
///   value for the overflow guard), with the dequeue under the mutex
///   whose predicate the waiters share (the pairing of the mutex's
///   critical section with the sequence increment is the port's scope,
///   ticket CEP-96). Modeled memory-ordering contract: the sequence
///   increment is Release; the waiter's read in step 1 and step 3 is
///   Acquire, so the increment's visibility creates the happens-before
///   edge the protocol depends on.
/// * `broadcast`: the linearization point is the paired increment of
///   `signal_seq` and the drain of the entire waiter queue, one
///   transition. Same mapping and ordering as `signal`.
/// * `wait_register`: the linearization point is the waiter's entry into
///   the FIFO (the queue's tail write). Mapping: plain stores inside the
///   caller's mutex critical section.
///
/// # Model boundary
///
/// This type models waiter accounting deterministically. Real atomic
/// sequence increments, park/unpark, spurious-wakeup policy, and the
/// futex-like fast path are the kernel port's scope (ticket CEP-96).
// CEP:WHAT: The condition variable: FIFO waiter queue plus monotonic signal sequence with one-waiter signal, drain broadcast, and a fail-closed u64 sequence ceiling.
// CEP:WHY: design.md 3.5 condition variables; the sequence counter is the accounting that turns "signal with no waiter" from a silent loss into a detectable event, which is the invariant the lost-wakeup protocol (documented above) is built on.
// CEP:STATUS: complete
// CEP:FAILURE: wait_register returns DuplicateWaiter/QueueFull; signal and broadcast return SequenceOverflow at the ceiling; broadcast returns InvalidArgument for an undersized buffer; all failures leave waiters and signal_seq unchanged; no panic (the guarded increment cannot overflow).
// CEP:ASSUMES: Caller supplies the guarding mutex and follows the documented protocol; single-owner model (atomic realization is port scope, ticket CEP-96).
// CEP:COST: wait_register O(waiters); signal O(1); broadcast O(waiters); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/sync_tests.rs; Kani proof proof_condvar_signal_seq_monotonic (CS-b26).
// CEP:SECURITY: TM-2: signal accounting never wraps (checked increment); a signal is either delivered to exactly one queued waiter or permanently recorded in the sequence, never silently dropped.
#[derive(Debug)]
pub struct CondVar<'a> {
    waiters: WaitQueue<'a>,
    // Crate-visible for the CS-b26 sequence-overflow state witness (also
    // used by the cfg(test) ceiling unit test).
    pub(crate) signal_seq: u64,
}

impl<'a> CondVar<'a> {
    /// The freshly constructed condition variable: no waiters, sequence
    /// at zero, over the caller's waiter backing.
    // CEP:WHAT: Constructs the empty condition variable over a caller-provided waiter backing.
    // CEP:WHY: Caller-provided backing keeps the crate allocation-free and the waiter capacity an explicit caller decision (Law 1); sequence zero is the first value the accounting will observe.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (a zero-length backing yields a condvar whose registrations fail QueueFull, a legal degenerate object).
    // CEP:ASSUMES: The caller owns the backing exclusively for the condvar's lifetime; the caller supplies the guarding mutex.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence.
    // CEP:SECURITY: Backing contents are untrusted and only the live ring is ever read.
    #[inline]
    pub fn new(waiter_backing: &'a mut [u64]) -> Self {
        Self {
            waiters: WaitQueue::new(waiter_backing),
            signal_seq: 0,
        }
    }

    /// Registers one waiter at the FIFO tail (protocol step 2).
    ///
    /// Fails closed with `SyncError::DuplicateWaiter` when the id is
    /// already registered and `SyncError::QueueFull` when the waiter
    /// backing is exhausted; the condvar is unchanged on both refusals.
    // CEP:WHAT: Registers a waiter id at the FIFO tail, refusing duplicates and capacity exhaustion transactionally.
    // CEP:WHY: design.md 3.5 condition variables; one registration per thread keeps the signal's exactly-one-wake accounting exact, and the capacity refusal makes the waiter bound the caller's decision.
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter or QueueFull with waiters and signal_seq unchanged; no panic.
    // CEP:ASSUMES: The caller brackets this call with its mutex per the documented protocol.
    // CEP:COST: O(waiters) via the queue's duplicate scan.
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence, test_transactionality_matrix.
    // CEP:SECURITY: A duplicate registration would let one signal account for one thread twice; refusing it keeps wake accounting one-to-one.
    pub fn wait_register(&mut self, tid: u64) -> Result<(), SyncError> {
        self.waiters.push(tid)
    }

    /// Wakes exactly one waiter if any, and increments the signal
    /// sequence unconditionally (protocol step 3's other half).
    ///
    /// Returns `Ok(Some(tid))` when a waiter was woken, `Ok(None)` when
    /// no waiter was queued (the signal is still recorded in the
    /// sequence). Fails closed with `SyncError::SequenceOverflow` when
    /// the sequence is at `u64::MAX`; nothing changes on that error.
    // CEP:ID: CS-a78
    // CEP:WHAT: Signals: wakes exactly the FIFO-front waiter if any, increments the sequence unconditionally, and refuses at the u64 sequence ceiling without mutation.
    // CEP:WHY: design.md 3.5 condition variables with the mandated linearization-point declaration; waking exactly one waiter and always incrementing the sequence are the two halves of the lost-wakeup protocol, and making them one transition is what keeps a no-waiter signal detectable instead of lost.
    // CEP:STATUS: complete
    // CEP:FAILURE: SequenceOverflow at the u64::MAX ceiling with waiters and sequence unchanged; Ok(None) when no waiter is queued (the sequence still advances); no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: The LOCK XADD realization of the paired increment-and-dequeue, and its Release/Acquire pairing with the waiter's sequence reads, are the kernel port's scope (ticket CEP-96).
    // CEP:COST: O(1); one queue pop, one checked increment.
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence, test_transactionality_matrix; Kani proof proof_condvar_signal_seq_monotonic.
    // CEP:SECURITY: The accounting increment happens on every signal, waiter or not, so no signal can silently vanish between a waiter's predicate check and its registration (TM-2 fail-closed discipline).
    pub fn signal(&mut self) -> Result<Option<u64>, SyncError> {
        if self.signal_seq == u64::MAX {
            return Err(SyncError::SequenceOverflow);
        }
        let woken = self.waiters.pop_front();
        self.signal_seq += 1;
        Ok(woken)
    }

    /// Wakes every queued waiter in FIFO order, writing their ids into
    /// the caller's buffer, and increments the signal sequence once.
    ///
    /// The caller buffer must have room for every currently queued
    /// waiter, otherwise the operation fails closed with
    /// `SyncError::InvalidArgument` and wakes nothing. Returns the number
    /// of waiters woken. Fails closed with `SyncError::SequenceOverflow`
    /// at the sequence ceiling; nothing changes on that error.
    // CEP:WHAT: Broadcasts: drains every waiter in FIFO order into a caller buffer sized for the full queue, increments the sequence once, and refuses undersized buffers or the sequence ceiling without mutation.
    // CEP:WHY: design.md 3.5 condition variables broadcast; draining all waiters with one sequence increment keeps the accounting one event, and the buffer-size refusal prevents silent truncation of the wake set (a dropped waiter is a lost wakeup).
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for an undersized buffer or SequenceOverflow at the ceiling, both with waiters and sequence unchanged; no panic.
    // CEP:ASSUMES: The drain-plus-increment pairing and its ordering are the kernel port's scope (ticket CEP-96).
    // CEP:COST: O(waiters); one ring step per woken waiter.
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence, test_wait_queue_fifo_order_and_capacity_exhaustion.
    // CEP:SECURITY: The woken set is exactly the live queue, in order; no waiter is skipped, duplicated, or fabricated.
    pub fn broadcast(&mut self, woken: &mut [u64]) -> Result<usize, SyncError> {
        if self.signal_seq == u64::MAX {
            return Err(SyncError::SequenceOverflow);
        }
        let waiter_count = self.waiters.len();
        let woken_count = self.waiters.wake_n(waiter_count, woken)?;
        self.signal_seq += 1;
        Ok(woken_count)
    }

    /// The signal sequence: the number of signal and broadcast events
    /// that have linearized since construction (protocol steps 1 and 3
    /// read it).
    // CEP:WHAT: Returns the monotonic signal sequence.
    // CEP:WHY: The waiter's two sequence reads (before the predicate check and after registration) are the lost-wakeup detector; a read-only accessor keeps mutation on the checked signal paths.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The value never wraps within the model (checked increments, fail-closed at u64::MAX).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence; Kani proof proof_condvar_signal_seq_monotonic.
    #[inline]
    pub const fn signal_seq(&self) -> u64 {
        self.signal_seq
    }

    /// The number of currently registered waiters.
    // CEP:WHAT: Returns the count of registered waiters.
    // CEP:WHY: Wake-accounting observation for tests and callers sizing broadcast buffers; single-sourced from the queue.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence.
    #[inline]
    pub const fn waiters_len(&self) -> usize {
        self.waiters.len()
    }
}

#[cfg(test)]
mod tests {
    //! Unit test for the sequence ceiling, reachable only through the
    //! crate-visible state witness (the same witness the CS-b26 Kani
    //! harness uses), because 2^64-1 live signals are outside any test
    //! budget. Not compiled into any non-test build.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::CondVar;
    use crate::error::SyncError;

    /// Waits used by the ceiling scenario.
    const CEILING_WAITERS: usize = 2;

    #[test]
    // CEP:WHAT: Places the condvar at the u64 sequence ceiling through the crate-visible witness with waiters registered, then asserts signal and broadcast fail closed with SequenceOverflow while the waiters and the sequence stay unchanged.
    // CEP:WHY: Every documented error code needs a hitting test (standards 61.1); SequenceOverflow is reachable in bounded time only through the state witness, so this unit test pins the same refusal the CS-b26 Kani harness proves over symbolic sequences.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
    // CEP:ASSUMES: Host test target; the ceiling is set directly because 2^64-1 live signals are outside any test budget (the Kani witness pattern).
    // CEP:COST: offline test execution; O(1) per operation.
    // CEP:EVIDENCE: cargo test -p civ-sync test_condvar_sequence_overflow_ceiling.
    fn test_condvar_sequence_overflow_ceiling() {
        let mut backing = [0u64; CEILING_WAITERS];
        let mut condvar = CondVar::new(&mut backing);
        condvar.wait_register(0x11).expect("register");
        condvar.wait_register(0x22).expect("register");
        condvar.signal_seq = u64::MAX;
        assert_eq!(
            condvar.signal().unwrap_err(),
            SyncError::SequenceOverflow,
            "signal at the ceiling fails closed"
        );
        assert_eq!(
            (condvar.signal_seq(), condvar.waiters_len()),
            (u64::MAX, CEILING_WAITERS),
            "the signal refusal leaves the sequence and waiters unchanged"
        );
        let mut woken = [0u64; CEILING_WAITERS];
        assert_eq!(
            condvar.broadcast(&mut woken).unwrap_err(),
            SyncError::SequenceOverflow,
            "broadcast at the ceiling fails closed"
        );
        assert_eq!(
            (condvar.signal_seq(), condvar.waiters_len()),
            (u64::MAX, CEILING_WAITERS),
            "the broadcast refusal leaves the sequence and waiters unchanged"
        );
    }
}
