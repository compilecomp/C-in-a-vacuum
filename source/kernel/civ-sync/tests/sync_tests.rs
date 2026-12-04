// CEP:FILE: source/kernel/civ-sync/tests/sync_tests.rs
// CEP:WHAT: Adversarial-dominant test suite for the synchronization models: ticket fairness and ceiling, mutex ownership and recursion bound, wait-queue FIFO/duplicate/capacity semantics, condition-variable lost-wakeup accounting, semaphore bounds and handoff, and the cross-primitive transactionality matrix.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.5 and CIV-REQ-004 make holder-less release, foreign unlock, recursion overflow, ticket wrap, duplicate registration, capacity exhaustion, count bounds, and lost wakeups the properties that must be pinned before the kernel port trusts these state machines.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-sync output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: foreign owners, duplicate waiters, unbounded counts, holder-less releases, undersized wake buffers.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-sync TicketLock, Mutex, WaitQueue, CondVar, Semaphore, SyncError
// CEP:TEST-QUOTA: 11 scenarios per change in this file plus the sequence-ceiling unit test in src/condvar.rs (12 crate scenarios); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 10 worst-case/adversarial in this file plus the adversarial ceiling unit test, 1 middle (92% adversarial across 12 crate scenarios); the happy path is embedded in the fairness and handoff scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync output recorded in verification/evidence/test-run.log

//! Adversarial tests for the synchronization models.

use civ_sync::{
    CondVar, Mutex, MutexState, Semaphore, SyncError, TicketLock, WaitQueue, RECURSION_LIMIT,
    SEM_MAX,
};

/// Distinct opaque thread ids used across the suite.
const TIDS: [u64; QUEUE_CAPACITY] = [0x11, 0x22, 0x33, 0x44];
/// Standard wait-queue capacity for the suite.
const QUEUE_CAPACITY: usize = 4;
/// Ticket count in the fairness scenario.
const FAIRNESS_ACQUIRES: u64 = 8;
/// A wake request larger than the queue capacity.
const WAKE_OVERSIZED: usize = 5;
/// Waiters used in handoff and broadcast scenarios.
const ENQUEUED_WAITERS: usize = 2;
/// Ids for the FIFO wrap scenario (more than capacity, forcing a ring wrap).
const FIFO_IDS: [u64; FIFO_COUNT] = [0x101, 0x102, 0x103, 0x104, 0x105, 0x106];
/// Number of ids in the FIFO wrap scenario.
const FIFO_COUNT: usize = 6;
/// One distinct mutex owner per role.
const OWNER_A: u64 = 0xAAAA_0001;
/// A second owner.
const OWNER_B: u64 = 0xBBBB_0002;
/// A third owner.
const OWNER_C: u64 = 0xCCCC_0003;

#[test]
// CEP:ID: CS-c52
// CEP:WHAT: Acquires FAIRNESS_ACQUIRES tickets and releases them one per step, asserting tickets are issued in ascending order, the holder is always the lowest outstanding ticket, and service advances in exact ticket order.
// CEP:WHY: design.md 3.5 spinlock fairness: the ticket formulation's core claim is FIFO service; this scenario pins issue order, holder identity, and the pending count at every step so any reordering fails the test.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the lock is used within its lifetime bound (8 tickets, far below the u64 ceiling).
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order; results recorded in verification/evidence/test-run.log.
fn test_ticket_lock_fairness_order() {
    let mut lock = TicketLock::new();
    let first = lock.acquire().expect("acquire within the lifetime bound");
    let second = lock.acquire().expect("acquire within the lifetime bound");
    assert_eq!(first.value(), 0, "the first ticket is numbered zero");
    assert_eq!(second.value(), 1, "tickets are issued in ascending order");
    assert!(lock.is_holder(first), "the first ticket is the holder");
    assert!(
        !lock.is_holder(second),
        "a later ticket never holds while an earlier one is outstanding"
    );
    let mut index = second.value() + 1;
    while index < FAIRNESS_ACQUIRES {
        let ticket = lock.acquire().expect("acquire within the lifetime bound");
        assert_eq!(
            ticket.value(),
            index,
            "tickets are issued in ascending order"
        );
        assert!(
            lock.is_holder(first),
            "the holder does not change while later tickets arrive"
        );
        assert!(
            !lock.is_holder(ticket),
            "a newly issued ticket never holds immediately"
        );
        index += 1;
    }
    let mut served: u64 = 0;
    while served < FAIRNESS_ACQUIRES {
        assert_eq!(lock.now_serving(), served, "service follows ticket order");
        assert_eq!(
            lock.pending(),
            FAIRNESS_ACQUIRES - served,
            "pending counts the outstanding tickets"
        );
        assert!(
            lock.is_locked(),
            "the lock is held while tickets are outstanding"
        );
        lock.release().expect("release while held");
        served += 1;
    }
    assert!(!lock.is_locked(), "the lock is unlocked after full service");
    assert_eq!(lock.pending(), 0);
    assert_eq!(lock.now_serving(), FAIRNESS_ACQUIRES);
    assert_eq!(lock.next_ticket(), FAIRNESS_ACQUIRES);
    let mut handoff = TicketLock::new();
    let first_ticket = handoff.acquire().expect("acquire");
    let second_ticket = handoff.acquire().expect("acquire");
    handoff.release().expect("release");
    assert!(
        handoff.is_holder(second_ticket),
        "service hands off to the next ticket in order"
    );
    assert!(
        !handoff.is_holder(first_ticket),
        "a served ticket never holds again"
    );
}

#[test]
// CEP:ID: CS-c53
// CEP:WHAT: Refuses release on a never-held lock and double release, with counters unchanged, and validates the from_counters restoration path against invariant-violating pairs.
// CEP:WHY: The holder-less release is the classic double-release corruption (design.md 3.5; TM-2); the state witness (both counters) must be byte-identical across the refusals, and the restoration constructor must refuse a served counter above the allocation counter.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_release_without_hold; results recorded in verification/evidence/test-run.log.
fn test_ticket_lock_release_without_hold() {
    let mut lock = TicketLock::new();
    assert_eq!(lock.release().unwrap_err(), SyncError::NotHeld);
    assert_eq!(
        (lock.now_serving(), lock.next_ticket()),
        (0, 0),
        "refusal leaves the counters unchanged"
    );
    assert_eq!(
        TicketLock::from_counters(0, 1).unwrap_err(),
        SyncError::InvalidArgument
    );
    let mut held = TicketLock::from_counters(1, 0)
        .expect("a valid held restoration with one outstanding ticket");
    assert!(held.is_locked());
    held.release().expect("release while held");
    assert_eq!(
        held.release().unwrap_err(),
        SyncError::NotHeld,
        "double release is refused"
    );
    assert_eq!(
        (held.now_serving(), held.next_ticket()),
        (1, 1),
        "the double-release refusal leaves the counters unchanged"
    );
}

#[test]
// CEP:ID: CS-c54
// CEP:WHAT: Places the lock at the u64 ticket ceiling via the restoration constructor, asserts acquire fails closed with TicketOverflow and the state is unchanged, and documents the maximum 2^64-1 in-flight window.
// CEP:WHY: design.md 3.5 overflow discipline: the u64 counters must never wrap, because wrapping reuses ticket values and breaks the ABA-freedom argument; the boundary state (next_ticket == u64::MAX, now_serving == 0) is the honest maximum pending window, and only the fail-closed refusal keeps it unreachable in the operation-derived state space.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the ceiling is reached through from_counters (the lock-debugging path) because 2^64-1 live acquires are outside test budgets, mirroring the Kani witness.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_overflow_boundary; results recorded in verification/evidence/test-run.log.
fn test_ticket_lock_overflow_boundary() {
    let mut ceiling = TicketLock::from_counters(u64::MAX, 0)
        .expect("the maximum in-flight window is a valid state");
    assert_eq!(
        ceiling.pending(),
        u64::MAX,
        "the maximum pending window is 2^64 - 1 tickets"
    );
    assert!(ceiling.is_locked());
    assert_eq!(ceiling.acquire().unwrap_err(), SyncError::TicketOverflow);
    assert_eq!(
        (ceiling.next_ticket(), ceiling.now_serving()),
        (u64::MAX, 0),
        "the ceiling refusal leaves the counters unchanged"
    );
    let mut near_ceiling =
        TicketLock::from_counters(u64::MAX, u64::MAX - 1).expect("the last held state is valid");
    assert_eq!(
        near_ceiling.acquire().unwrap_err(),
        SyncError::TicketOverflow
    );
    near_ceiling
        .release()
        .expect("the last outstanding ticket releases");
    assert!(!near_ceiling.is_locked());
    assert_eq!(
        near_ceiling.acquire().unwrap_err(),
        SyncError::TicketOverflow,
        "the exhausted lock fails closed forever"
    );
    let mut fresh = TicketLock::new();
    let first = fresh.acquire().expect("a fresh lock acquires");
    let second = fresh.acquire().expect("a fresh lock acquires");
    assert_eq!(first.value(), 0);
    assert_eq!(second.value(), 1);
    assert_ne!(
        first.value(),
        second.value(),
        "ticket values are never reused"
    );
}

#[test]
// CEP:ID: CS-c55
// CEP:WHAT: Locks as one owner, then asserts a foreign lock and a foreign try_lock fail without state change, a foreign unlock is refused with the state unchanged, unlock on an unlocked mutex is refused, and try_lock from Unlocked acquires.
// CEP:WHY: design.md 3.5 mutex ownership; unlock-by-non-owner with state unchanged is the exact corruption case (TM-2) the state machine must refuse, and the MutexState witness pins it field-for-field.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_mutex_owner_exclusivity_and_non_owner_unlock; results recorded in verification/evidence/test-run.log.
fn test_mutex_owner_exclusivity_and_non_owner_unlock() {
    let mut mutex = Mutex::new();
    assert!(matches!(mutex.lock(OWNER_A), Ok(())));
    let held = MutexState::Locked {
        owner: OWNER_A,
        recursion: 1,
    };
    assert_eq!(mutex.state(), held);
    assert_eq!(mutex.lock(OWNER_B).unwrap_err(), SyncError::MutexHeld);
    assert_eq!(
        mutex.state(),
        held,
        "a refused foreign lock leaves the state unchanged"
    );
    assert!(
        !mutex.try_lock(OWNER_B).unwrap(),
        "a foreign try_lock does not acquire"
    );
    assert_eq!(
        mutex.state(),
        held,
        "a refused foreign try_lock leaves the state unchanged"
    );
    assert_eq!(mutex.unlock(OWNER_B).unwrap_err(), SyncError::NotOwner);
    assert_eq!(
        mutex.state(),
        held,
        "a refused foreign unlock leaves the state unchanged"
    );
    assert!(matches!(mutex.unlock(OWNER_A), Ok(())));
    assert_eq!(mutex.state(), MutexState::Unlocked);
    assert_eq!(
        mutex.unlock(OWNER_A).unwrap_err(),
        SyncError::NotHeld,
        "unlock on an unlocked mutex is refused"
    );
    assert_eq!(
        mutex.state(),
        MutexState::Unlocked,
        "the holder-less refusal leaves the state unchanged"
    );
    assert!(
        mutex.try_lock(OWNER_C).unwrap(),
        "a try_lock from Unlocked acquires"
    );
    assert_eq!(
        mutex.state(),
        MutexState::Locked {
            owner: OWNER_C,
            recursion: 1
        }
    );
    assert_eq!(mutex.recursion(), 1);
}

#[test]
// CEP:ID: CS-c56
// CEP:WHAT: Recurses to exactly RECURSION_LIMIT, asserts the next lock and try_lock fail with RecursionLimit and the state unchanged, then unwinds one level per unlock to Unlocked.
// CEP:WHY: design.md 3.5 bounded recursion: the recursion counter must saturate at the named limit instead of wrapping; the state witness at the limit and the exact one-per-unwind decrement pin both directions.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; RECURSION_LIMIT is 16.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_mutex_recursion_limit; results recorded in verification/evidence/test-run.log.
fn test_mutex_recursion_limit() {
    let mut mutex = Mutex::new();
    assert!(matches!(mutex.lock(OWNER_A), Ok(())));
    let mut depth: u16 = 1;
    while depth < RECURSION_LIMIT {
        assert!(matches!(mutex.lock(OWNER_A), Ok(())));
        depth += 1;
    }
    assert_eq!(
        mutex.recursion(),
        RECURSION_LIMIT,
        "the recursion counter saturates at the limit"
    );
    assert_eq!(mutex.lock(OWNER_A).unwrap_err(), SyncError::RecursionLimit);
    assert_eq!(
        mutex.recursion(),
        RECURSION_LIMIT,
        "the refused recursion leaves the depth unchanged"
    );
    assert_eq!(
        mutex.try_lock(OWNER_A).unwrap_err(),
        SyncError::RecursionLimit
    );
    assert_eq!(mutex.recursion(), RECURSION_LIMIT);
    assert!(matches!(mutex.unlock(OWNER_A), Ok(())));
    assert_eq!(
        mutex.recursion(),
        RECURSION_LIMIT - 1,
        "the owner's unlock peels exactly one level"
    );
    while mutex.is_locked() {
        assert!(matches!(mutex.unlock(OWNER_A), Ok(())));
    }
    assert_eq!(mutex.state(), MutexState::Unlocked);
    assert_eq!(mutex.owner(), None);
}

#[test]
// CEP:ID: CS-c57
// CEP:WHAT: Pushes a duplicate id and a full queue (both refused with length unchanged), then exercises wake_n(0), an undersized wake buffer (InvalidArgument, wakes nothing), and an oversized wake_n that drains the whole queue in push order.
// CEP:WHY: design.md 3.5 wait-queue semantics: duplicate registration would break one-wake-per-waiter accounting, capacity exhaustion must be a typed refusal, and wake_n must never silently truncate (an undersized buffer is a caller defect that must fail closed).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; a 4-slot backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_duplicate_push_and_wake_bounds; results recorded in verification/evidence/test-run.log.
fn test_wait_queue_duplicate_push_and_wake_bounds() {
    let mut backing = [0u64; QUEUE_CAPACITY];
    let mut queue = WaitQueue::new(&mut backing);
    queue.push(TIDS[0]).expect("the first push succeeds");
    assert_eq!(queue.push(TIDS[0]).unwrap_err(), SyncError::DuplicateWaiter);
    assert_eq!(
        queue.len(),
        1,
        "the refused duplicate leaves the length unchanged"
    );
    queue.push(TIDS[1]).expect("push");
    queue.push(TIDS[2]).expect("push");
    queue.push(TIDS[3]).expect("push");
    assert_eq!(queue.len(), QUEUE_CAPACITY);
    assert_eq!(queue.push(0xDEAD).unwrap_err(), SyncError::QueueFull);
    assert_eq!(
        queue.len(),
        QUEUE_CAPACITY,
        "the refused full push leaves the length unchanged"
    );
    let mut woken = [0u64; WAKE_OVERSIZED];
    assert_eq!(
        queue.wake_n(0, &mut woken).unwrap(),
        0,
        "wake_n(0) wakes nothing"
    );
    assert_eq!(queue.len(), QUEUE_CAPACITY);
    let mut small = [0u64; QUEUE_CAPACITY - 1];
    assert_eq!(
        queue.wake_n(QUEUE_CAPACITY, &mut small).unwrap_err(),
        SyncError::InvalidArgument,
        "an undersized wake buffer fails closed"
    );
    assert_eq!(
        queue.len(),
        QUEUE_CAPACITY,
        "the refused wake wakes nothing"
    );
    let drained = queue
        .wake_n(WAKE_OVERSIZED, &mut woken)
        .expect("an oversized wake drains the queue");
    assert_eq!(
        drained, QUEUE_CAPACITY,
        "fewer waiters than requested is not an error"
    );
    assert!(queue.is_empty());
    let mut compare = 0;
    while compare < QUEUE_CAPACITY {
        assert_eq!(
            woken[compare], TIDS[compare],
            "the drain preserves push order"
        );
        compare += 1;
    }
}

#[test]
// CEP:ID: CS-c58
// CEP:WHAT: Refuses a negative initial count, releases at the SEM_MAX ceiling with the count unchanged, decrements on acquire, and walks the zero-count enqueue path with direct FIFO handoff that never passes through the count.
// CEP:WHY: design.md 3.5 semaphore bounds and handoff: the count is the permit authority, so construction and the ceiling are fail-closed boundaries, and the direct handoff is the property that no permit sits unclaimed while a waiter sleeps.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; SEM_MAX is i32::MAX.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_semaphore_bounds_and_waiter_handoff; results recorded in verification/evidence/test-run.log.
fn test_semaphore_bounds_and_waiter_handoff() {
    let mut backing = [0u64; QUEUE_CAPACITY];
    assert_eq!(
        Semaphore::new(-1, &mut backing).unwrap_err(),
        SyncError::InvalidArgument
    );
    let mut semaphore =
        Semaphore::new(SEM_MAX, &mut backing).expect("the ceiling is a legal initial count");
    assert_eq!(semaphore.count(), SEM_MAX);
    assert_eq!(semaphore.release().unwrap_err(), SyncError::SemaphoreMax);
    assert_eq!(
        semaphore.count(),
        SEM_MAX,
        "the ceiling refusal leaves the count unchanged"
    );
    assert!(
        semaphore.acquire(TIDS[0]).unwrap(),
        "a counting acquire takes a permit"
    );
    assert_eq!(
        semaphore.count(),
        SEM_MAX - 1,
        "a counting acquire decrements by one"
    );
    let mut empty = [0u64; QUEUE_CAPACITY];
    let mut waiter_sem = Semaphore::new(0, &mut empty).expect("zero is a legal initial count");
    assert!(
        !waiter_sem.acquire(TIDS[0]).unwrap(),
        "a zero count enqueues the waiter"
    );
    assert!(
        !waiter_sem.acquire(TIDS[1]).unwrap(),
        "the second waiter enqueues behind the first"
    );
    assert_eq!(waiter_sem.waiting(), ENQUEUED_WAITERS);
    assert_eq!(waiter_sem.count(), 0);
    assert_eq!(
        waiter_sem.release().unwrap(),
        Some(TIDS[0]),
        "the handoff wakes the FIFO front first"
    );
    assert_eq!(
        waiter_sem.count(),
        0,
        "the handoff does not pass through the count"
    );
    assert_eq!(waiter_sem.release().unwrap(), Some(TIDS[1]));
    assert_eq!(
        waiter_sem.release().unwrap(),
        None,
        "with no waiter the release counts"
    );
    assert_eq!(waiter_sem.count(), 1);
    assert!(
        waiter_sem.acquire(TIDS[2]).unwrap(),
        "the released permit is taken by the next acquire"
    );
    assert_eq!(waiter_sem.count(), 0);
}

#[test]
// CEP:ID: CS-c59
// CEP:WHAT: Signals with no waiters (the sequence still advances, the wakeup is recorded, and a waiter's sequence recheck detects it), registers waiters, signals exactly the front one, broadcasts the rest in order, and refuses duplicate registration and undersized broadcast buffers.
// CEP:WHY: design.md 3.5 condition variables: the lost-wakeup protocol depends on every signal being counted whether or not a waiter exists; this scenario walks the full documented protocol (read sequence, register, re-read sequence) plus the duplicate and buffer-bound refusals.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; a 4-slot waiter backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_condvar_lost_wakeup_sequence; results recorded in verification/evidence/test-run.log.
fn test_condvar_lost_wakeup_sequence() {
    let mut backing = [0u64; QUEUE_CAPACITY];
    let mut condvar = CondVar::new(&mut backing);
    let seq_before = condvar.signal_seq();
    assert_eq!(
        condvar.signal().unwrap(),
        None,
        "a signal with no waiter wakes nobody"
    );
    assert_eq!(
        condvar.signal_seq(),
        seq_before + 1,
        "a signal with no waiter is still counted"
    );
    assert_ne!(
        condvar.signal_seq(),
        seq_before,
        "the waiter's sequence recheck detects the intervening signal"
    );
    condvar.wait_register(TIDS[0]).expect("register");
    condvar.wait_register(TIDS[1]).expect("register");
    assert_eq!(condvar.waiters_len(), ENQUEUED_WAITERS);
    let seq_mid = condvar.signal_seq();
    assert_eq!(
        condvar.signal().unwrap(),
        Some(TIDS[0]),
        "a signal wakes exactly the front waiter"
    );
    assert_eq!(condvar.signal_seq(), seq_mid + 1);
    assert_eq!(condvar.waiters_len(), 1);
    let mut woken = [0u64; QUEUE_CAPACITY];
    assert_eq!(
        condvar.broadcast(&mut woken).unwrap(),
        1,
        "broadcast drains the remaining waiters"
    );
    assert_eq!(woken[0], TIDS[1], "broadcast preserves FIFO order");
    assert_eq!(condvar.waiters_len(), 0);
    assert_eq!(
        condvar.broadcast(&mut woken).unwrap(),
        0,
        "broadcast on an empty queue counts and wakes nothing"
    );
    condvar.wait_register(TIDS[0]).expect("register");
    condvar.wait_register(TIDS[1]).expect("register");
    assert_eq!(
        condvar.wait_register(TIDS[1]).unwrap_err(),
        SyncError::DuplicateWaiter
    );
    let mut small = [0u64; 1];
    assert_eq!(
        condvar.broadcast(&mut small).unwrap_err(),
        SyncError::InvalidArgument,
        "an undersized broadcast buffer fails closed"
    );
    assert_eq!(
        condvar.waiters_len(),
        ENQUEUED_WAITERS,
        "the refused broadcast wakes nobody"
    );
}

#[test]
// CEP:ID: CS-c60
// CEP:WHAT: For every primitive, snapshots the state witness, applies each failing operation, and asserts the witness is unchanged after every refusal (ticket counters, mutex state, queue length plus drained order, condvar sequence and waiters, semaphore count and waiters).
// CEP:WHY: design.md 3.5 / CIV-REQ-004 transactionality: a failed synchronization operation must leave the primitive exactly as it was, because a partial mutation is precisely the state corruption the state machines exist to prevent; the drained-order checks witness queue contents, not just lengths.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; each primitive is placed in a contended or boundary state before the error matrix.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_transactionality_matrix; results recorded in verification/evidence/test-run.log.
fn test_transactionality_matrix() {
    let mut lock = TicketLock::from_counters(u64::MAX, 0).expect("boundary state");
    assert_eq!(lock.acquire().unwrap_err(), SyncError::TicketOverflow);
    assert_eq!(
        (lock.now_serving(), lock.next_ticket()),
        (0, u64::MAX),
        "ticket refusal is transactional"
    );
    let mut mutex = Mutex::new();
    assert!(matches!(mutex.lock(OWNER_A), Ok(())));
    let held = MutexState::Locked {
        owner: OWNER_A,
        recursion: 1,
    };
    assert_eq!(mutex.unlock(OWNER_B).unwrap_err(), SyncError::NotOwner);
    assert_eq!(mutex.state(), held, "foreign unlock is transactional");
    assert_eq!(mutex.lock(OWNER_B).unwrap_err(), SyncError::MutexHeld);
    assert_eq!(mutex.state(), held, "foreign lock is transactional");
    assert!(matches!(mutex.unlock(OWNER_A), Ok(())));
    assert_eq!(mutex.unlock(OWNER_A).unwrap_err(), SyncError::NotHeld);
    assert_eq!(
        mutex.state(),
        MutexState::Unlocked,
        "holder-less unlock is transactional"
    );
    let mut backing = [0u64; QUEUE_CAPACITY];
    let mut queue = WaitQueue::new(&mut backing);
    queue.push(TIDS[0]).expect("push");
    queue.push(TIDS[1]).expect("push");
    assert_eq!(queue.push(TIDS[1]).unwrap_err(), SyncError::DuplicateWaiter);
    assert_eq!(
        queue.len(),
        ENQUEUED_WAITERS,
        "duplicate push is transactional"
    );
    let mut woken = [0u64; QUEUE_CAPACITY];
    assert_eq!(
        queue.wake_n(QUEUE_CAPACITY, &mut woken[1..]).unwrap_err(),
        SyncError::InvalidArgument
    );
    assert_eq!(
        queue.len(),
        ENQUEUED_WAITERS,
        "undersized wake is transactional"
    );
    assert_eq!(
        queue.wake_n(ENQUEUED_WAITERS, &mut woken).unwrap(),
        ENQUEUED_WAITERS
    );
    assert_eq!(
        (woken[0], woken[1]),
        (TIDS[0], TIDS[1]),
        "the drain order witnesses the unchanged contents"
    );
    let mut empty = [0u64; QUEUE_CAPACITY];
    let mut condvar = CondVar::new(&mut empty);
    condvar.wait_register(TIDS[0]).expect("register");
    condvar.wait_register(TIDS[1]).expect("register");
    let seq = condvar.signal_seq();
    assert_eq!(
        condvar.wait_register(TIDS[0]).unwrap_err(),
        SyncError::DuplicateWaiter
    );
    assert_eq!(
        (condvar.signal_seq(), condvar.waiters_len()),
        (seq, ENQUEUED_WAITERS),
        "duplicate registration is transactional"
    );
    let mut tiny = [0u64; 1];
    assert_eq!(
        condvar.broadcast(&mut tiny).unwrap_err(),
        SyncError::InvalidArgument
    );
    assert_eq!(
        (condvar.signal_seq(), condvar.waiters_len()),
        (seq, ENQUEUED_WAITERS),
        "undersized broadcast is transactional"
    );
    let mut sem_backing = [0u64; QUEUE_CAPACITY];
    let mut semaphore = Semaphore::new(SEM_MAX, &mut sem_backing).expect("ceiling state");
    assert_eq!(semaphore.release().unwrap_err(), SyncError::SemaphoreMax);
    assert_eq!(
        (semaphore.count(), semaphore.waiting()),
        (SEM_MAX, 0),
        "ceiling release is transactional"
    );
    let mut zero_backing = [0u64; QUEUE_CAPACITY];
    let mut zero_sem = Semaphore::new(0, &mut zero_backing).expect("zero count");
    assert!(
        !zero_sem.acquire(TIDS[0]).unwrap(),
        "a zero count enqueues the waiter"
    );
    assert_eq!(
        zero_sem.acquire(TIDS[0]).unwrap_err(),
        SyncError::DuplicateWaiter
    );
    assert_eq!(
        (zero_sem.count(), zero_sem.waiting()),
        (0, 1),
        "duplicate acquire is transactional"
    );
}

#[test]
// CEP:ID: CS-c61
// CEP:WHAT: Drives the ring through a wrap (push to capacity, pop the front, push past the wrap point, drain), asserting FIFO order across the wrap, exhaustion on refill, pop_front None and wake_n zero on the empty queue.
// CEP:WHY: design.md 3.5 wait queues: the ring's wrap point is where FIFO order bugs hide (a wrong modulo or head advance reorders exactly there); this scenario forces the wrap and drains, so any reorder fails the test.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 4-slot backing with 6 total ids.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_wait_queue_fifo_wrap_and_exhaustion; results recorded in verification/evidence/test-run.log.
fn test_wait_queue_fifo_wrap_and_exhaustion() {
    let mut backing = [0u64; QUEUE_CAPACITY];
    let mut queue = WaitQueue::new(&mut backing);
    let mut fill = 0;
    while fill < QUEUE_CAPACITY {
        queue.push(FIFO_IDS[fill]).expect("fill to capacity");
        fill += 1;
    }
    assert_eq!(queue.pop_front(), Some(FIFO_IDS[0]), "the front pops first");
    assert_eq!(queue.pop_front(), Some(FIFO_IDS[1]));
    queue
        .push(FIFO_IDS[QUEUE_CAPACITY])
        .expect("push after pops");
    queue
        .push(FIFO_IDS[QUEUE_CAPACITY + 1])
        .expect("push wrapping the ring");
    assert_eq!(queue.len(), QUEUE_CAPACITY);
    assert_eq!(
        queue.push(FIFO_IDS[0]).unwrap_err(),
        SyncError::QueueFull,
        "the refilled queue is exhausted"
    );
    let mut woken = [0u64; FIFO_COUNT];
    assert_eq!(
        queue.wake_n(FIFO_COUNT, &mut woken).unwrap(),
        QUEUE_CAPACITY
    );
    let mut order = 0;
    while order < QUEUE_CAPACITY {
        let expected = FIFO_IDS[order + ENQUEUED_WAITERS];
        assert_eq!(woken[order], expected, "FIFO order survives the ring wrap");
        order += 1;
    }
    assert!(queue.is_empty());
    assert_eq!(
        queue.pop_front(),
        None,
        "popping an empty queue is None, not an error"
    );
    assert_eq!(
        queue.wake_n(FIFO_COUNT, &mut woken).unwrap(),
        0,
        "waking an empty queue wakes nothing"
    );
    queue
        .push(FIFO_IDS[0])
        .expect("the drained queue accepts pushes again");
    assert_eq!(queue.len(), 1);
}

#[test]
// CEP:WHAT: Renders every SyncError variant through Display: three exact pinned messages and total nonempty rendering for the full variant set.
// CEP:WHY: Standards 25.3.1 analog: kernel diagnostics must render allocation-free fixed strings; pinning representative exact messages and total nonempty output for every variant keeps Display honest without a per-variant screenshot.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; Display uses core formatting only.
// CEP:COST: offline test execution; O(variants).
// CEP:EVIDENCE: cargo test -p civ-sync test_sync_error_display; results recorded in verification/evidence/test-run.log.
fn test_sync_error_display() {
    assert_eq!(
        SyncError::TicketOverflow.to_string(),
        "ticket counter at u64 ceiling"
    );
    assert_eq!(
        SyncError::RecursionLimit.to_string(),
        "recursion limit exceeded"
    );
    assert_eq!(
        SyncError::SemaphoreMax.to_string(),
        "semaphore count at maximum"
    );
    let variants = [
        SyncError::InvalidArgument,
        SyncError::TicketOverflow,
        SyncError::NotHeld,
        SyncError::MutexHeld,
        SyncError::NotOwner,
        SyncError::RecursionLimit,
        SyncError::DuplicateWaiter,
        SyncError::QueueFull,
        SyncError::SequenceOverflow,
        SyncError::SemaphoreMax,
        SyncError::RwLockHeld,
        SyncError::WriterPending,
        SyncError::ReaderLimit,
        SyncError::ModeMismatch,
        SyncError::GenerationOverflow,
        SyncError::CpuIdOutOfRange,
        SyncError::CycleDetected,
        SyncError::StackFull,
        SyncError::EpochOverflow,
        SyncError::DeferredFull,
    ];
    let mut index = 0;
    while index < variants.len() {
        let text = variants[index].to_string();
        assert!(!text.is_empty(), "every variant renders a nonempty message");
        index += 1;
    }
}
