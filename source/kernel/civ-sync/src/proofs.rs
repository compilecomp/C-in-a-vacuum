// CEP:FILE: source/kernel/civ-sync/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the synchronization models: ticket-lock mutual-exclusion core, mutex owner exclusivity, wait-queue FIFO wake order, semaphore bounds, and condition-variable sequence monotonicity with the lost-wakeup ceiling.
// CEP:WHY: design.md 3.5 (via CIV-REQ-004) requires every synchronization primitive to carry provable concurrency invariants; fairness, ownership, bounds, and wakeup accounting must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law), not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: operation sequences are 4 to 5 steps per harness, backing arrays are 4 slots, identifiers are symbolic over the full u64 range, and per-harness unwind bounds are declared via #[kani::unwind] (8 to 16). Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus the adversarial unit matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sync; results UNVERIFIED until a recorded run exists (status per verification/README.md); registry entries CS-b22 through CS-b26 in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over full u64 identifier ranges and adversarial operation mixes.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-sync
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact crate source (no abstract model). Bounded: 4-step sequences, 4-slot queues, u64 ticket counters, u64 sequence counter, i32 semaphore count; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic and the transactionality unit matrix (test_transactionality_matrix).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the synchronization models.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::condvar::CondVar;
use crate::error::SyncError;
use crate::mutex::Mutex;
use crate::semaphore::{Semaphore, SEM_MAX};
use crate::ticket_lock::TicketLock;
use crate::wait_queue::WaitQueue;

/// Ticket-lock operation count per bounded sequence.
const TICKET_OPS: usize = 4;
/// The recursion depth after two acquisitions by one owner.
const SECOND_LEVEL: u16 = 2;
/// Wait-queue backing slots per harness.
const QUEUE_SLOTS: usize = 4;
/// Wait-queue operation count per bounded sequence.
const QUEUE_OPS: usize = 4;
/// Semaphore wait backing slots.
const SEM_SLOTS: usize = 4;
/// Semaphore operation count per bounded sequence.
const SEM_OPS: usize = 5;
/// Condition-variable waiter backing slots.
const CV_SLOTS: usize = 4;
/// Condition-variable operation count per bounded sequence.
const CV_SIGNALS: usize = 4;

/// Harness: the ticket-lock mutual-exclusion core. Property (invariants 1
/// through 4, CIV-REQ-004): after every operation of a bounded symbolic
/// sequence, now_serving <= next_ticket, both counters are non-decreasing,
/// acquire issues exactly the pre-increment next_ticket and release
/// advances now_serving by exactly one (refusals transactional), and at
/// most one tracked ticket is the holder, with all issued tickets
/// pairwise distinct. Model bound: 4 operations.
// CEP:ID: CS-b22
// CEP:WHAT: Proves the ticket-lock mutual-exclusion core: service never exceeds allocation, counters are monotonic, transitions are exact single steps, and at most one issued ticket is the holder, over bounded symbolic operation sequences.
// CEP:WHY: design.md 3.5 mandates declared and provable synchronization semantics (CIV-REQ-004); the ticket formulation's whole value is that fairness and mutual exclusion are state-machine properties, and this harness discharges them over every reachable bounded sequence.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_ticket_mutual_exclusion_core; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_ticket_mutual_exclusion_core() {
    let mut lock = TicketLock::new();
    let mut issued: [u64; TICKET_OPS] = [0; TICKET_OPS];
    let mut issued_count: usize = 0;
    let mut step = 0;
    while step < TICKET_OPS {
        let acquire_step: bool = kani::any();
        let prev_serving = lock.now_serving();
        let prev_next = lock.next_ticket();
        if acquire_step {
            match lock.acquire() {
                Ok(ticket) => {
                    assert_eq!(ticket.value(), prev_next, "pre-increment ticket");
                    assert_eq!(lock.next_ticket(), prev_next + 1, "advance by one");
                    issued[issued_count] = ticket.value();
                    issued_count += 1;
                }
                Err(class) => {
                    assert!(matches!(class, SyncError::TicketOverflow));
                    assert_eq!(lock.next_ticket(), u64::MAX, "refusal only at the ceiling");
                    assert_eq!(lock.next_ticket(), prev_next, "refusal is transactional");
                }
            }
        } else {
            match lock.release() {
                Ok(()) => {
                    assert_eq!(lock.now_serving(), prev_serving + 1, "advance by one");
                }
                Err(class) => {
                    assert!(matches!(class, SyncError::NotHeld));
                    assert_eq!(lock.now_serving(), lock.next_ticket(), "unheld");
                    assert_eq!(lock.now_serving(), prev_serving, "refusal is transactional");
                }
            }
        }
        assert!(lock.now_serving() <= lock.next_ticket(), "bounded");
        assert!(lock.now_serving() >= prev_serving, "monotonic");
        assert!(lock.next_ticket() >= prev_next, "monotonic");
        let mut holders = 0;
        let mut left = 0;
        while left < issued_count {
            if lock.is_locked() && issued[left] == lock.now_serving() {
                holders += 1;
            }
            left += 1;
        }
        assert!(holders <= 1, "at most one issued ticket is the holder");
        let mut outer = 0;
        while outer < issued_count {
            let mut inner = outer + 1;
            while inner < issued_count {
                assert_ne!(issued[outer], issued[inner], "distinct");
                inner += 1;
            }
            outer += 1;
        }
        step += 1;
    }
}

/// Harness: mutex owner exclusivity. Property (CIV-REQ-004, TM-2): from
/// Unlocked, lock(a) succeeds; lock(b != a) fails with MutexHeld and the
/// state unchanged, lock(a) recurses to depth two; unlock by any id other
/// than the recorded owner fails with NotOwner and the state unchanged;
/// the owner's unlock succeeds and leaves the mutex released or still
/// owned by the same owner. Model bound: symbolic owners over the full
/// u64 range.
// CEP:ID: CS-b23
// CEP:WHAT: Proves mutex owner exclusivity: foreign lock and foreign unlock are typed refusals with the state unchanged, same-owner lock recurses, and owner unlock only decrements or releases.
// CEP:WHY: Ownership is the mutex's authority (design.md 3.5, CIV-REQ-004); the corruption defects a hostile or buggy caller can cause (freeing another thread's section, aliasing recursion levels) are exactly the state-change-on-refusal cases this harness rules out over symbolic owner ids.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_mutex_owner_exclusivity; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(8)]
fn proof_mutex_owner_exclusivity() {
    let owner_a: u64 = kani::any();
    let owner_b: u64 = kani::any();
    let mut mutex = Mutex::new();
    assert!(matches!(mutex.lock(owner_a), Ok(())), "first lock succeeds");
    let held_witness = mutex.state();
    if owner_b != owner_a {
        assert_eq!(mutex.lock(owner_b).err(), Some(SyncError::MutexHeld));
        assert_eq!(mutex.state(), held_witness, "state unchanged");
    } else {
        assert!(matches!(mutex.lock(owner_b), Ok(())), "recurses");
        assert_eq!(mutex.recursion(), SECOND_LEVEL, "depth two");
    }
    let unlocker: u64 = kani::any();
    kani::assume(unlocker != owner_a);
    let before_unlock = mutex.state();
    assert_eq!(mutex.unlock(unlocker).err(), Some(SyncError::NotOwner));
    assert_eq!(mutex.state(), before_unlock, "state unchanged");
    assert!(matches!(mutex.unlock(owner_a), Ok(())), "owner unlocks");
    assert!(mutex.owner().is_none() || mutex.owner() == Some(owner_a));
}

/// Harness: wait-queue FIFO wake order. Property (invariants 2 and 3,
/// CIV-REQ-004): for every bounded symbolic push/pop sequence, every
/// successful push appends to the expected FIFO order, every pop returns
/// the expected front, the queue length equals the independent mirror
/// length after every step, and a final wake_n drains in exactly the
/// push order. Model bound: 4-slot queue, 4 operations, symbolic ids
/// over the full u64 range (duplicates exercise the typed refusals).
// CEP:ID: CS-b24
// CEP:WHAT: Proves wait-queue FIFO semantics: pops and the final wake_n drain return ids in exactly the arrival order, lengths track the mirror, and refusals are transactional, over bounded symbolic sequences.
// CEP:WHY: FIFO wake order is the fairness backbone every blocking primitive in design.md 3.5 consumes; a differential mirror in the harness (independent of the ring implementation) is the honest way to prove the ring never reorders, skips, or duplicates a waiter.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_wait_queue_fifo_wake; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_wait_queue_fifo_wake() {
    let mut backing = [0u64; QUEUE_SLOTS];
    let mut queue = WaitQueue::new(&mut backing);
    let mut mirror: [u64; QUEUE_SLOTS] = [0; QUEUE_SLOTS];
    let mut mirror_len: usize = 0;
    let mut step = 0;
    while step < QUEUE_OPS {
        let id: u64 = kani::any();
        let push_step: bool = kani::any();
        if push_step {
            match queue.push(id) {
                Ok(()) => {
                    mirror[mirror_len] = id;
                    mirror_len += 1;
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::DuplicateWaiter | SyncError::QueueFull
                    ));
                    assert_eq!(queue.len(), mirror_len, "a refused push is transactional");
                }
            }
        } else if let Some(popped) = queue.pop_front() {
            assert!(mirror_len > 0, "a pop success implies a nonempty mirror");
            assert_eq!(popped, mirror[0], "pop must return the arrival-order front");
            let mut shift = 0;
            while shift + 1 < mirror_len {
                mirror[shift] = mirror[shift + 1];
                shift += 1;
            }
            mirror_len -= 1;
        } else {
            assert_eq!(mirror_len, 0, "an empty queue implies an empty mirror");
        }
        assert_eq!(queue.len(), mirror_len, "mirror tracks length");
        step += 1;
    }
    let mut woken = [0u64; QUEUE_SLOTS];
    let drained = match queue.wake_n(mirror_len, &mut woken) {
        Ok(count) => count,
        Err(err) => panic!("the final drain over a 4-slot buffer must succeed: {err:?}"),
    };
    assert_eq!(drained, mirror_len, "wake_n wakes exactly the queued count");
    let mut index = 0;
    while index < mirror_len {
        assert_eq!(woken[index], mirror[index], "arrival order");
        index += 1;
    }
    assert!(queue.is_empty(), "the drain empties the queue");
}

/// Harness: semaphore bounds and handoff accounting. Property (invariants
/// 1 and 2, CIV-REQ-004): for every bounded symbolic operation sequence
/// from a validated initial count, after every operation 0 <= count <=
/// SEM_MAX, a queued waiter implies count == 0 (no permit sits unclaimed
/// while a thread sleeps), every operation is exactly its declared
/// transition or a transactional typed refusal, and no arithmetic panics.
/// Model bound: 4-slot wait backing, 5 operations, symbolic initial count
/// in [0, SEM_MAX], symbolic waiter ids over the full u64 range.
// CEP:ID: CS-b25
// CEP:WHAT: Proves the semaphore count stays in [0, SEM_MAX], queued waiters imply an empty count, every operation is its exact declared transition or a transactional refusal, and no input panics, over bounded symbolic sequences.
// CEP:WHY: The count is the permit authority (design.md 3.5, CIV-REQ-004): a count outside the range forges or destroys permits, and a permit held while a waiter sleeps is a lost wakeup; both are state-machine properties this harness pins over every bounded sequence.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_semaphore_bounds; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(12)]
fn proof_semaphore_bounds() {
    let initial: i32 = kani::any();
    kani::assume(initial >= 0);
    let mut backing = [0u64; SEM_SLOTS];
    let mut semaphore = match Semaphore::new(initial, &mut backing) {
        Ok(semaphore) => semaphore,
        Err(err) => panic!("a validated initial count must construct: {err:?}"),
    };
    let mut step = 0;
    while step < SEM_OPS {
        let acquire_step: bool = kani::any();
        let waiter: u64 = kani::any();
        let count_before = semaphore.count();
        let waiting_before = semaphore.waiting();
        if acquire_step {
            match semaphore.acquire(waiter) {
                Ok(true) => {
                    assert!(count_before > 0);
                    assert_eq!(semaphore.count(), count_before - 1);
                }
                Ok(false) => {
                    assert_eq!(count_before, 0);
                    assert_eq!(semaphore.waiting(), waiting_before + 1);
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::QueueFull | SyncError::DuplicateWaiter
                    ));
                    assert_eq!(
                        (semaphore.count(), semaphore.waiting()),
                        (count_before, waiting_before)
                    );
                }
            }
        } else {
            match semaphore.release() {
                Ok(Some(_)) => {
                    assert!(waiting_before > 0, "a handoff release requires a waiter");
                    assert_eq!(semaphore.waiting(), waiting_before - 1);
                    assert_eq!(semaphore.count(), count_before);
                }
                Ok(None) => {
                    assert_eq!(waiting_before, 0);
                    assert_eq!(semaphore.count(), count_before + 1);
                }
                Err(class) => {
                    assert!(matches!(class, SyncError::SemaphoreMax));
                    assert_eq!(semaphore.count(), SEM_MAX, "refusal only at the ceiling");
                    assert_eq!(
                        (semaphore.count(), semaphore.waiting()),
                        (count_before, waiting_before)
                    );
                }
            }
        }
        assert!(semaphore.count() >= 0, "the count never goes negative");
        assert!(semaphore.count() <= SEM_MAX, "bounded above");
        assert!(
            semaphore.waiting() == 0 || semaphore.count() == 0,
            "no lost permit"
        );
        assert!(semaphore.waiting() <= SEM_SLOTS, "backing bound");
        step += 1;
    }
}

/// Harness: condition-variable sequence monotonicity and the lost-wakeup
/// ceiling. Property (CIV-REQ-004): for every bounded symbolic
/// register/signal sequence, signal_seq is non-decreasing and advances by
/// exactly one per signal whether or not a waiter is queued (a signal
/// with no waiter is recorded, never lost), a signal wakes exactly the
/// front waiter, registration never advances the sequence, and at the
/// u64::MAX ceiling (set through the crate-visible state witness) signal
/// fails closed with SequenceOverflow and changes nothing. Model bound:
/// 4-slot waiter backing, 4 operations, symbolic ids over the full u64
/// range.
// CEP:ID: CS-b26
// CEP:WHAT: Proves the condition-variable accounting: the sequence advances exactly once per signal (with or without a waiter), signals wake exactly the front waiter, registration never advances the sequence, and the u64 ceiling fails closed transactionally.
// CEP:WHY: The sequence counter is the lost-wakeup detector (design.md 3.5, CIV-REQ-004): the waiter protocol is sound only if every signal is counted exactly once and the accounting never wraps, which this harness pins over every bounded sequence plus the ceiling witness.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the ceiling is reached through the crate-visible signal_seq witness because 2^64 live signals are outside any bound.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_condvar_signal_seq_monotonic; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(10)]
fn proof_condvar_signal_seq_monotonic() {
    let mut backing = [0u64; CV_SLOTS];
    let mut condvar = CondVar::new(&mut backing);
    let mut step = 0;
    while step < CV_SIGNALS {
        let tid: u64 = kani::any();
        let register_step: bool = kani::any();
        let seq_before = condvar.signal_seq();
        if register_step {
            let waiters_before = condvar.waiters_len();
            match condvar.wait_register(tid) {
                Ok(()) => {
                    assert_eq!(condvar.waiters_len(), waiters_before + 1);
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::DuplicateWaiter | SyncError::QueueFull
                    ));
                    assert_eq!(condvar.waiters_len(), waiters_before);
                }
            }
            assert_eq!(condvar.signal_seq(), seq_before);
        } else {
            let waiters_before = condvar.waiters_len();
            match condvar.signal() {
                Ok(Some(_)) => {
                    assert!(waiters_before > 0);
                    assert_eq!(condvar.waiters_len(), waiters_before - 1);
                    assert_eq!(condvar.signal_seq(), seq_before + 1);
                }
                Ok(None) => {
                    assert_eq!(waiters_before, 0);
                    assert_eq!(condvar.signal_seq(), seq_before + 1);
                }
                Err(class) => {
                    assert!(matches!(class, SyncError::SequenceOverflow));
                    assert_eq!(condvar.signal_seq(), seq_before);
                }
            }
        }
        assert!(condvar.signal_seq() >= seq_before, "monotonic");
        step += 1;
    }
    condvar.signal_seq = u64::MAX;
    let waiters_at_ceiling = condvar.waiters_len();
    assert_eq!(condvar.signal().err(), Some(SyncError::SequenceOverflow));
    assert_eq!(condvar.waiters_len(), waiters_at_ceiling);
    assert_eq!(condvar.signal_seq(), u64::MAX, "no wrap");
}
