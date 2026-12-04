// CEP:FILE: source/kernel/civ-sync/tests/futex_tests.rs
// CEP:WHAT: Adversarial regression matrices for the futex-like compare-and-sleep (ticket CEP-98): the mismatch arm never queues, the match arm queues FIFO, duplicate waiters and capacity exhaustion are transactional, wake-one/wake-n/wake-all return the exact FIFO ids with undersized-buffer refusals, and the word stays caller-owned across every operation.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.5.6 makes the compare-and-block protocol's anti-lost-wakeup property (sleep only while the word still equals the expected value) and the wake accounting the properties that must be pinned before the port implements the bucket-locked realization.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test; the word is a core AtomicU32 owned by the test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-sync.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: stale predicates, duplicate waiters, undersized wake buffers, and capacity exhaustion.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-sync Futex, SyncError, core AtomicU32
// CEP:TEST-QUOTA: 2 matrix suites in this file (CS-c130)
// CEP:TEST-DISTRIBUTION: 2 adversarial suites (100%): the compare-and-sleep contract and the wake order/bounds; the happy path is asserted only as the baseline of each matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the futex-like compare-and-sleep.

use core::sync::atomic::{AtomicU32, Ordering};

use civ_sync::{Futex, SyncError};

/// First waiter thread id.
const WAITER_A: u64 = 0x201;
/// Second waiter thread id.
const WAITER_B: u64 = 0x202;
/// Third waiter thread id.
const WAITER_C: u64 = 0x203;
/// Waiter backing slots.
const WAITER_SLOTS: usize = 3;
/// Two queued waiters.
const TWO_WAITERS: usize = 2;
/// The expected word value used by the contract matrix.
const EXPECTED_WORD: u32 = 0x5359_4E43;
/// A word value that differs from the expected one.
const CHANGED_WORD: u32 = 0x5359_4E44;

#[test]
// CEP:ID: CS-c130
// CEP:WHAT: Drives the compare-and-sleep contract: a mismatched word returns Ok(false) and never queues (the anti-lost-wakeup arm), a matching word queues the waiter (Ok(true)), a queued id cannot double-queue, capacity exhaustion is transactional, and the word value is untouched by every queue operation.
// CEP:WHY: design.md 3.5.6's blocking path mandate ("prevents a lost wakeup between checking the user-space word and entering the kernel wait queue"); the mismatch arm is the detection half — a waiter that sleeps on a stale predicate is the lost wakeup — and the caller-owned word's immutability under queueing is the ownership discipline the port's bucket protocol depends on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; a 3-slot waiter backing; the word is written with Release stores between calls (the caller's fast path).
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_futex_compare_and_sleep_contract.
fn test_futex_compare_and_sleep_contract() {
    let mut backing = [0u64; WAITER_SLOTS];
    let mut futex = Futex::new(&mut backing);
    let word = AtomicU32::new(EXPECTED_WORD);
    word.store(CHANGED_WORD, Ordering::Release);
    assert!(
        !futex.wait(&word, EXPECTED_WORD, WAITER_A).unwrap(),
        "a mismatched compare never queues the waiter"
    );
    assert_eq!(futex.queued(), 0, "the mismatch arm touches no queue state");
    assert!(!futex.contains(WAITER_A), "the mismatch arm parks nobody");
    word.store(EXPECTED_WORD, Ordering::Release);
    assert!(
        futex.wait(&word, EXPECTED_WORD, WAITER_A).unwrap(),
        "a matching compare queues the waiter"
    );
    assert_eq!(futex.queued(), 1);
    assert!(futex.contains(WAITER_A));
    word.store(CHANGED_WORD, Ordering::Release);
    assert!(
        !futex.wait(&word, EXPECTED_WORD, WAITER_B).unwrap(),
        "a later mismatch still never queues"
    );
    assert_eq!(futex.queued(), 1, "the queued set is unchanged");
    // The duplicate arm needs a MATCHING compare: the mismatch arm precedes
    // the enqueue path (CEP:FAILURE precedence), so the word must be restored
    // to the expected value before the duplicate probe.
    word.store(EXPECTED_WORD, Ordering::Release);
    assert_eq!(
        futex.wait(&word, EXPECTED_WORD, WAITER_A).unwrap_err(),
        SyncError::DuplicateWaiter,
        "a queued waiter cannot double-queue"
    );
    assert_eq!(futex.queued(), 1, "the duplicate refusal is transactional");
    // The capacity sections need their own matching word (CHANGED_WORD).
    word.store(CHANGED_WORD, Ordering::Release);
    let mut small_backing = [0u64; 1];
    let mut tiny = Futex::new(&mut small_backing);
    assert!(
        tiny.wait(&word, CHANGED_WORD, WAITER_A).unwrap(),
        "first waiter fits"
    );
    assert_eq!(
        tiny.wait(&word, CHANGED_WORD, WAITER_B).unwrap_err(),
        SyncError::QueueFull,
        "a one-slot backing refuses the second waiter"
    );
    assert!(
        !tiny.contains(WAITER_B),
        "the capacity refusal parks nobody"
    );
    let mut empty_backing = [0u64; 0];
    let mut degenerate = Futex::new(&mut empty_backing[..0]);
    assert_eq!(
        degenerate.wait(&word, CHANGED_WORD, WAITER_A).unwrap_err(),
        SyncError::QueueFull,
        "a zero-length backing is a legal degenerate futex"
    );
    assert_eq!(
        word.load(Ordering::Relaxed),
        CHANGED_WORD,
        "the word is caller-owned and untouched"
    );
}

#[test]
// CEP:ID: CS-c140
// CEP:WHAT: Drives the wake paths: wake-one pops the FIFO front (None on empty), wake-n drains in arrival order refusing undersized buffers, wake-all returns the full arrival-order set refusing a short buffer, and the drain order survives a requeue cycle.
// CEP:WHY: design.md 3.5.6's required wake operations; the returned ids are the scheduler-side unpark inputs, so exact FIFO order and exact counts are the wake accounting (a skipped or duplicated wake is a lost or double wakeup), and the undersized-buffer refusals keep the wake sets untruncated.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; a 3-slot waiter backing.
// CEP:COST: offline test execution; O(n) per drain.
// CEP:EVIDENCE: cargo test -p civ-sync test_futex_wake_order_and_bounds.
fn test_futex_wake_order_and_bounds() {
    let mut backing = [0u64; WAITER_SLOTS];
    let mut futex = Futex::new(&mut backing);
    let word = AtomicU32::new(EXPECTED_WORD);
    assert_eq!(
        futex.wake_one().unwrap(),
        None,
        "waking an empty queue is None, not an error"
    );
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_A).unwrap());
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_B).unwrap());
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_C).unwrap());
    assert_eq!(futex.queued(), WAITER_SLOTS);
    assert_eq!(
        futex.wake_one().unwrap(),
        Some(WAITER_A),
        "wake-one takes the FIFO front"
    );
    let mut woken = [0u64; TWO_WAITERS];
    assert_eq!(
        futex.wake_n(WAITER_SLOTS, &mut woken).unwrap_err(),
        SyncError::InvalidArgument,
        "an undersized buffer wakes nothing"
    );
    assert_eq!(futex.queued(), TWO_WAITERS, "the refusal is transactional");
    assert_eq!(
        futex.wake_n(TWO_WAITERS, &mut woken).unwrap(),
        TWO_WAITERS,
        "wake-n drains exactly the requested count"
    );
    assert_eq!((woken[0], woken[1]), (WAITER_B, WAITER_C), "FIFO order");
    assert_eq!(futex.queued(), 0);
    assert_eq!(
        futex.wake_n(TWO_WAITERS, &mut woken).unwrap(),
        0,
        "an empty drain wakes nothing"
    );
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_A).unwrap());
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_B).unwrap());
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_C).unwrap());
    let mut all = [0u64; WAITER_SLOTS];
    let mut short = [0u64; TWO_WAITERS];
    assert_eq!(
        futex.wake_all(&mut short).unwrap_err(),
        SyncError::InvalidArgument,
        "wake-all refuses a buffer smaller than the queue"
    );
    assert_eq!(futex.queued(), WAITER_SLOTS, "the refusal is transactional");
    assert_eq!(futex.wake_all(&mut all).unwrap(), WAITER_SLOTS);
    assert_eq!(
        (all[0], all[1], all[2]),
        (WAITER_A, WAITER_B, WAITER_C),
        "wake-all returns the full arrival order"
    );
    assert_eq!(futex.queued(), 0, "the queue drains completely");
    assert_eq!(
        futex.wake_all(&mut all).unwrap(),
        0,
        "waking-all an empty queue wakes nothing"
    );
    assert!(futex.wait(&word, EXPECTED_WORD, WAITER_B).unwrap());
    assert_eq!(
        futex.wake_one().unwrap(),
        Some(WAITER_B),
        "the requeue cycle starts fresh"
    );
}
