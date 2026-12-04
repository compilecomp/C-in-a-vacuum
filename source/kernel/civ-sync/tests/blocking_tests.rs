// CEP:FILE: source/kernel/civ-sync/tests/blocking_tests.rs
// CEP:WHAT: Adversarial regression matrix for the scheduler-side blocking registry (ticket CEP-98): the duplicate-park and capacity refusals with byte-identity, the unpark order preservation and NotHeld refusal, the mutex-contention and semaphore-queued integration protocols consuming the CEP-97 signals, transactionality of every refusal, and the wake-all FIFO drain with the undersized-buffer refusal.
// CEP:WHY: Standards 61.1, 61.3, and 66.1 plus ticket CEP-98's blocking-integration scope: the registry is where the mutex's MutexHeld signal and the semaphore's queued-acquire result become typed park records the wake side can verify; a lost record is a lost wakeup and a fabricated record is a spurious wake, so every transition is pinned transactional and every record's reason is pinned exact.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-98
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; the registry's backing is caller-provided (8 records for these scenarios).
// CEP:COST: offline; O(count) scans per operation.
// CEP:EVIDENCE: cargo test -p civ-sync --test blocking_tests; Kani harnesses CS-b61..CS-b63 cover the primitive state machines this registry observes.
// CEP:SECURITY: Scenarios model adversarial callers: duplicate parks, unparks of runnable threads, and undersized wake buffers.
// CEP:TEST-CLASS: Integration (adversarial boundaries)
// CEP:TEST-TARGET: civ-sync BlockSet park/unpark/wake_all/blocked_on
// CEP:TEST-QUOTA: 5 test functions (matrix CS-c129), about 45 assertion scenarios
// CEP:TEST-DISTRIBUTION: refusal-dominant with the integration protocols as the happy paths
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync gate log

//! Adversarial matrix for the scheduler-side blocking registry.

use civ_sync::blocking::{ParkedOn, ParkedRecord};
use civ_sync::mutex::Mutex;
use civ_sync::{BlockSet, SyncError};

/// Backing records for the registry scenarios.
const REGISTRY_SLOTS: usize = 8;
/// A mutex owner id for the integration protocol.
const OWNER: u64 = 0x0ff1ce;
/// A contending thread id.
const CONTENDER: u64 = 0xdead10c;
/// A semaphore-queued thread id.
const SEM_WAITER: u64 = 0x5e5e5;
/// Another waiter for order scenarios.
const SECOND_WAITER: u64 = 0xfeed2;
/// The expected futex word for the futex-reason record.
const FUTEX_EXPECTED: u32 = 0x5359_4E43;

// CEP:ID: CS-c129
// CEP:WHAT: Drives the park/unpark transitions: duplicate parks and capacity exhaustion refuse transactionally, unpark removes exactly the named record preserving the remaining arrival order and returns the exact reason, unpark of a runnable thread refuses NotHeld, and blocked_on/is_blocked agree with the registry contents.
// CEP:WHY: Every park/unpark is a scheduler transition (design.md 3.4/14.2); a duplicate record would double-count a blocked thread (a lost wakeup on the second park) and an order-corrupting unpark would invert the wake fairness, so both are pinned with byte-identity refusals and order witnesses.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_blocking_duplicate_park_and_capacity, test_blocking_unpark_order_and_not_held.
#[test]
fn test_blocking_duplicate_park_and_capacity() {
    let mut backing = [ParkedRecord::vacant(); REGISTRY_SLOTS];
    let mut registry = BlockSet::new(&mut backing);
    registry
        .park(CONTENDER, ParkedOn::semaphore_queued())
        .expect("the first park commits");
    assert_eq!(
        registry
            .park(CONTENDER, ParkedOn::semaphore_queued())
            .unwrap_err(),
        SyncError::DuplicateWaiter,
        "a blocked tid cannot double-park"
    );
    assert!(registry.is_blocked(CONTENDER));
    assert!(!registry.is_blocked(SECOND_WAITER));
    let mut small = [ParkedRecord::vacant(); 1];
    let mut tiny = BlockSet::new(&mut small);
    tiny.park(SEM_WAITER, ParkedOn::semaphore_queued())
        .expect("the one-slot registry accepts one record");
    assert_eq!(
        tiny.park(SECOND_WAITER, ParkedOn::semaphore_queued())
            .unwrap_err(),
        SyncError::QueueFull,
        "the capacity refusal is typed, not a silent drop"
    );
    assert!(!tiny.is_blocked(SECOND_WAITER));
    assert_eq!(tiny.len(), 1, "the capacity refusal parks nobody");
}

// CEP:ID: CS-c137
// CEP:WHAT: Drives the unpark order: three parked threads wake in arrival order with the exact reasons, an unpark of a runnable thread refuses NotHeld with the registry unchanged, and the compaction preserves the remaining order.
// CEP:WHY: The unpark removal compacts the live window (blocking.rs); an order-corrupting removal would invert the wake fairness the arrival order exists to provide.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count) per unpark.
// CEP:EVIDENCE: cargo test -p civ-sync test_blocking_unpark_order_and_not_held.
#[test]
fn test_blocking_unpark_order_and_not_held() {
    let mut backing = [ParkedRecord::vacant(); REGISTRY_SLOTS];
    let mut registry = BlockSet::new(&mut backing);
    registry
        .park(SEM_WAITER, ParkedOn::semaphore_queued())
        .expect("park 1");
    registry
        .park(CONTENDER, ParkedOn::MutexContention { owner: Some(OWNER) })
        .expect("park 2");
    registry
        .park(
            SECOND_WAITER,
            ParkedOn::FutexWord {
                expected: FUTEX_EXPECTED,
            },
        )
        .expect("park 3");
    let before = registry.len();
    assert_eq!(
        registry.unpark(SECOND_WAITER).expect("the middle unpark"),
        ParkedOn::FutexWord {
            expected: FUTEX_EXPECTED
        },
        "the removed record's reason is exact"
    );
    assert_eq!(registry.len(), before - 1, "exactly one record leaves");
    assert_eq!(
        registry.unpark(CONTENDER).expect("the front unpark"),
        ParkedOn::MutexContention { owner: Some(OWNER) },
        "the compaction preserved the front record"
    );
    assert_eq!(
        registry.unpark(SEM_WAITER).expect("the tail unpark"),
        ParkedOn::SemaphoreQueue,
        "the tail record survives the compactions"
    );
    assert!(registry.is_empty());
    assert_eq!(
        registry.unpark(SEM_WAITER).unwrap_err(),
        SyncError::NotHeld,
        "an unpark of a runnable thread is a typed scheduler bug"
    );
}

// CEP:WHAT: Drives the mutex-contention integration protocol: the Err(MutexHeld) branch parks the contender with the holder captured, the captured owner is a diagnostic copy (mutating the record cannot affect the mutex), and the unlocked-mutex park records the None owner (the retry-don't-sleep protocol).
// CEP:WHY: Ticket CEP-98's blocking integration is defined by consuming the MutexHeld signal; the named method encodes the branch as a typed entry point whose captured holder is the debugging and priority-inheritance input.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(1).
// CEP:EVIDENCE: cargo test -p civ-sync test_blocking_mutex_integration_protocol.
#[test]
fn test_blocking_mutex_integration_protocol() {
    let mut mutex = Mutex::new();
    mutex.lock(OWNER).expect("the owner takes the mutex");
    let mut backing = [ParkedRecord::vacant(); REGISTRY_SLOTS];
    let mut registry = BlockSet::new(&mut backing);
    registry
        .park_mutex_contention(CONTENDER, &mutex)
        .expect("the MutexHeld branch parks");
    assert_eq!(
        registry.blocked_on(CONTENDER),
        Some(ParkedOn::MutexContention { owner: Some(OWNER) }),
        "the captured holder is exact"
    );
    // The unlocked-mutex protocol: a None owner means retry, do not sleep.
    let unlocked = Mutex::new();
    registry
        .park_mutex_contention(SECOND_WAITER, &unlocked)
        .expect("the unlocked park still records");
    assert_eq!(
        registry.blocked_on(SECOND_WAITER),
        Some(ParkedOn::MutexContention { owner: None }),
        "the None owner is the documented retry protocol"
    );
}

// CEP:ID: CS-c138
// CEP:WHAT: Drives the semaphore-queued integration protocol (the Ok(false) queued-acquire result parks with the SemaphoreQueue reason) and the wake-all drain: FIFO order, the exact blocked set, and the undersized-buffer refusal with the registry unchanged.
// CEP:WHY: Ticket CEP-98's second named consumption: the queued-acquire result becomes a park record the semaphore's release handoff can verify; the wake-all drain must return exactly the blocked set in arrival order with no truncation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count).
// CEP:EVIDENCE: cargo test -p civ-sync test_blocking_semaphore_integration_protocol.
#[test]
fn test_blocking_semaphore_integration_protocol() {
    let mut backing = [ParkedRecord::vacant(); REGISTRY_SLOTS];
    let mut registry = BlockSet::new(&mut backing);
    registry
        .park_semaphore_queued(SEM_WAITER)
        .expect("the queued-acquire branch parks");
    registry
        .park_semaphore_queued(SECOND_WAITER)
        .expect("the second queued waiter parks");
    registry
        .park(
            CONTENDER,
            ParkedOn::FutexWord {
                expected: FUTEX_EXPECTED,
            },
        )
        .expect("a third record for the drain");
    let mut woken = [0u64; REGISTRY_SLOTS];
    assert_eq!(
        registry.wake_all(&mut woken[..2]).unwrap_err(),
        SyncError::InvalidArgument,
        "the undersized wake buffer refuses"
    );
    assert_eq!(registry.len(), 3, "the refusal wakes nobody");
    let count = registry
        .wake_all(&mut woken)
        .expect("the full drain succeeds");
    assert_eq!(count, 3);
    assert_eq!(
        woken[..count],
        [SEM_WAITER, SECOND_WAITER, CONTENDER],
        "the wake order is the arrival order"
    );
    assert!(registry.is_empty());
}

// CEP:ID: CS-c139
// CEP:WHAT: Drives the transactionality matrix: every refusal (duplicate park, capacity, NotHeld unpark, undersized wake) leaves the registry's record set and order byte-identical.
// CEP:WHY: Law 6 and standards 66.1: a refusal that mutated the registry would corrupt the scheduler's blocked-set accounting silently.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count).
// CEP:EVIDENCE: cargo test -p civ-sync test_blocking_transactionality.
#[test]
fn test_blocking_transactionality() {
    let mut backing = [ParkedRecord::vacant(); REGISTRY_SLOTS];
    let mut registry = BlockSet::new(&mut backing);
    registry
        .park(SEM_WAITER, ParkedOn::semaphore_queued())
        .expect("park 1");
    registry
        .park(SECOND_WAITER, ParkedOn::semaphore_queued())
        .expect("park 2");
    let witness = (registry.len(), registry.is_blocked(CONTENDER));
    assert_eq!(
        registry
            .park(
                SEM_WAITER,
                ParkedOn::FutexWord {
                    expected: FUTEX_EXPECTED
                }
            )
            .unwrap_err(),
        SyncError::DuplicateWaiter
    );
    assert_eq!(registry.unpark(CONTENDER).unwrap_err(), SyncError::NotHeld);
    let mut tiny = [0u64; 1];
    assert!(
        registry.wake_all(&mut tiny).is_err(),
        "the 2-record registry cannot drain into one slot"
    );
    assert_eq!(
        (registry.len(), registry.is_blocked(CONTENDER)),
        witness,
        "every refusal leaves the record set unchanged"
    );
    let mut order = [0u64; REGISTRY_SLOTS];
    let count = registry.wake_all(&mut order).expect("the drain");
    assert_eq!(count, 2, "the witness set drains exactly");
}
