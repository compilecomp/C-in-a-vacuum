// CEP:FILE: source/kernel/civ-sync/tests/rwlock_tests.rs
// CEP:WHAT: Adversarial regression matrices for the read-write lock (ticket CEP-98): reader/writer exclusion with the prefer-writer refusal, queued-writer FIFO handoff on both unlock paths, the unlock-mismatch taxonomy with transactional byte-identity, the try variants' no-queueing discipline, and the ceiling unit-test witness.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.5.5 and CIV-REQ-004 make mode contention, writer starvation policy, handoff integrity, and the mode-mismatch unlocks the properties that must be pinned before the kernel port trusts this state machine.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test; the reader-count ceiling is reached through the cfg(test) state witness in src/rwlock.rs because 2^32-1 acquisitions are outside any test budget.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-sync; the ceiling unit test test_rwlock_reader_limit_ceiling in src/rwlock.rs; Kani harness CS-b61.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: foreign owners, mismatched unlock modes, duplicate queued writers, self-deadlock recursion probes, and capacity exhaustion.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-sync RwLock, RwLockMode, SyncError
// CEP:TEST-QUOTA: 4 matrix suites in this file (CS-c134) plus the reader-limit ceiling unit test in src/rwlock.rs
// CEP:TEST-DISTRIBUTION: 4 adversarial suites (100%): exclusion, handoff, mismatch taxonomy with byte-identity, try-variant discipline; the happy path is asserted only as the baseline of each matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the read-write lock.

use civ_sync::{RwLock, RwLockMode, SyncError};

/// First reader thread id (the park-reason matrix in blocking_tests.rs
/// exercises reader ids; here reads are anonymous).
const READER_A: u64 = 0x10;
/// First writer thread id.
const WRITER_X: u64 = 0xAA;
/// Second writer thread id.
const WRITER_Y: u64 = 0xBB;
/// Third writer thread id.
const WRITER_Z: u64 = 0xCC;
/// Writer-queue backing slots.
const WRITER_SLOTS: usize = 4;
/// Two queued writers.
const TWO_WRITERS: usize = 2;
/// One queued writer.
const ONE_WRITER: usize = 1;
/// Reader count after two acquisitions.
const TWO_READERS: u32 = 2;
/// Reader count after three acquisitions.
const THREE_READERS: u32 = 3;
/// Reader count after one acquisition.
const ONE_READER_COUNT: u32 = 1;

#[test]
// CEP:ID: CS-c134
// CEP:WHAT: Drives the exclusion core: reads share the Unlocked lock, a queued writer arms the prefer-writer refusal (WriterPending) for new readers while existing readers keep their count, write-held refuses readers with RwLockHeld, and same-owner write recursion is refused as self-deadlock.
// CEP:WHY: design.md 3.5.5 read-write locks; the mode-classification matrix is where a wrong state word would either share a writer's section (corruption) or refuse legal reads (deadlock), and the prefer-writer arm is the declared starvation-bounded policy this scenario pins.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 4-slot writer backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_reader_writer_exclusion.
fn test_rwlock_reader_writer_exclusion() {
    let mut backing = [0u64; WRITER_SLOTS];
    let mut lock = RwLock::new(&mut backing);
    assert!(matches!(lock.mode(), RwLockMode::Unlocked), "fresh lock");
    assert!(lock.read_lock().is_ok(), "the first read takes read mode");
    assert!(lock.read_lock().is_ok(), "reads share the lock");
    assert_eq!(lock.readers(), TWO_READERS);
    assert_eq!(lock.writer(), None, "read mode has no writer");
    let queued = lock.write_lock(WRITER_X).unwrap();
    assert!(!queued, "the writer queues behind the readers");
    assert_eq!(lock.writers_pending(), ONE_WRITER);
    assert_eq!(
        lock.read_lock().unwrap_err(),
        SyncError::WriterPending,
        "the prefer-writer policy refuses new readers"
    );
    assert_eq!(
        lock.readers(),
        TWO_READERS,
        "the refused read leaves the reader count unchanged"
    );
    let late = lock.write_lock(WRITER_Y).unwrap();
    assert!(!late, "a second writer queues FIFO behind the first");
    assert_eq!(lock.writers_pending(), TWO_WRITERS);
    assert!(
        lock.read_lock().is_err(),
        "a duplicate-ish read while a writer is queued stays refused"
    );
    let held = lock.read_unlock().unwrap();
    assert_eq!(held, None, "a non-final reader unlock is a pure decrement");
    let promoted = lock.read_unlock().unwrap();
    assert_eq!(
        promoted,
        Some(WRITER_X),
        "the last reader hands off to the front writer"
    );
    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: WRITER_X });
    assert_eq!(lock.readers(), 0, "write mode has no readers");
    assert_eq!(
        lock.read_lock().unwrap_err(),
        SyncError::RwLockHeld,
        "readers cannot share a writer's section"
    );
    assert_eq!(
        lock.write_lock(WRITER_X).unwrap_err(),
        SyncError::RwLockHeld,
        "recursive write acquisition is refused as self-deadlock"
    );
    assert_eq!(
        lock.writers_pending(),
        ONE_WRITER,
        "the self-deadlock probe never queues"
    );
}

#[test]
// CEP:ID: CS-c148
// CEP:WHAT: Drives the handoff chain: two queued writers are served in FIFO order across successive unlocks, the direct handoff never leaves the lock floating, and the final unlock releases to Unlocked.
// CEP:WHY: design.md 3.5.5 read-write locks; the handoff is the no-lost-wakeup discipline for the write side (a woken writer owns the lock by construction), and FIFO service is the fairness witness the policy's starvation bound depends on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 4-slot writer backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff.
fn test_rwlock_writer_preference_and_handoff() {
    let mut backing = [0u64; WRITER_SLOTS];
    let mut lock = RwLock::new(&mut backing);
    assert!(
        lock.write_lock(WRITER_X).unwrap(),
        "the first writer takes the lock"
    );
    assert!(!lock.write_lock(WRITER_Y).unwrap(), "Y queues behind X");
    assert!(!lock.write_lock(WRITER_Z).unwrap(), "Z queues behind Y");
    assert_eq!(lock.writers_pending(), TWO_WRITERS);
    assert_eq!(
        lock.write_unlock(WRITER_X).unwrap(),
        Some(WRITER_Y),
        "X's unlock hands off directly to the FIFO front Y"
    );
    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: WRITER_Y });
    assert_eq!(lock.writers_pending(), ONE_WRITER);
    assert_eq!(
        lock.write_unlock(WRITER_Y).unwrap(),
        Some(WRITER_Z),
        "Y's unlock hands off to Z"
    );
    assert_eq!(
        lock.write_unlock(WRITER_Z).unwrap(),
        None,
        "the last writer releases"
    );
    assert!(matches!(lock.mode(), RwLockMode::Unlocked));
    assert_eq!(lock.writers_pending(), 0);
    assert!(
        lock.read_lock().is_ok(),
        "the released lock is readable again"
    );
    assert!(lock.read_lock().is_ok());
    assert!(!lock.write_lock(WRITER_X).unwrap(), "a writer queues again");
    assert_eq!(
        lock.read_lock().unwrap_err(),
        SyncError::WriterPending,
        "the re-armed policy refuses readers"
    );
    assert_eq!(
        lock.read_unlock().unwrap(),
        None,
        "the first surviving reader decrements the count"
    );
    assert_eq!(
        lock.read_unlock().unwrap(),
        Some(WRITER_X),
        "the last of the surviving readers hands off to the queued writer"
    );
    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: WRITER_X });
}

#[test]
// CEP:ID: CS-c149
// CEP:WHAT: Drives the unlock-mismatch taxonomy and transactionality: read unlock on write-held (ModeMismatch), write unlock on read-held (ModeMismatch), foreign write unlock (NotOwner), both unlocks on Unlocked (NotHeld), and every refusal leaves mode and queue byte-identical.
// CEP:WHY: design.md 3.5.5 read-write locks; the mode-mismatch unlocks are the ticket's named unlock-mismatch class (a reader unlocking a writer's section must be a typed failure, not a count corruption), and byte-identity is the TM-2 discipline this crate's transactionality matrix pattern pins.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 4-slot writer backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_transactionality_and_unlock_mismatch.
fn test_rwlock_transactionality_and_unlock_mismatch() {
    let mut backing = [0u64; WRITER_SLOTS];
    let mut lock = RwLock::new(&mut backing);
    assert_eq!(
        lock.read_unlock().unwrap_err(),
        SyncError::NotHeld,
        "read unlock on the unlocked lock fails closed"
    );
    assert_eq!(
        lock.write_unlock(WRITER_X).unwrap_err(),
        SyncError::NotHeld,
        "write unlock on the unlocked lock fails closed"
    );
    assert!(lock.write_lock(WRITER_X).unwrap());
    let write_held = lock.mode();
    assert_eq!(
        lock.read_unlock().unwrap_err(),
        SyncError::ModeMismatch,
        "reader unlock on the write-held lock is the mismatch class"
    );
    assert_eq!(
        lock.mode(),
        write_held,
        "the mismatch refusal is transactional"
    );
    assert_eq!(
        lock.write_unlock(WRITER_Y).unwrap_err(),
        SyncError::NotOwner,
        "a foreign id cannot release the owner's section"
    );
    assert_eq!(
        lock.mode(),
        write_held,
        "the non-owner refusal is transactional"
    );
    assert!(lock.write_unlock(WRITER_X).unwrap().is_none());
    assert!(lock.read_lock().is_ok());
    assert!(lock.read_lock().is_ok());
    assert!(lock.read_lock().is_ok());
    let read_held = lock.mode();
    assert_eq!(
        lock.write_unlock(READER_A).unwrap_err(),
        SyncError::ModeMismatch,
        "write unlock with readers present is the mismatch class"
    );
    assert_eq!(
        lock.mode(),
        read_held,
        "the write-on-read refusal is transactional"
    );
    assert_eq!(
        lock.readers(),
        THREE_READERS,
        "the mismatch refusal never decrements the count"
    );
    assert!(
        !lock.write_lock(WRITER_X).unwrap(),
        "the writer queues behind the readers"
    );
    assert_eq!(
        lock.write_lock(WRITER_X).unwrap_err(),
        SyncError::DuplicateWaiter,
        "a queued writer cannot double-queue"
    );
    assert_eq!(
        (lock.mode(), lock.writers_pending()),
        (read_held, ONE_WRITER),
        "the duplicate refusal is transactional"
    );
    assert_eq!(
        SyncError::RwLockHeld.to_string(),
        "rwlock held in an incompatible mode"
    );
    assert_eq!(
        SyncError::WriterPending.to_string(),
        "a writer is queued ahead of readers"
    );
    assert_eq!(
        SyncError::ModeMismatch.to_string(),
        "unlock mode does not match the held mode"
    );
    assert_eq!(
        SyncError::ReaderLimit.to_string(),
        "rwlock reader count at u32 ceiling"
    );
}

#[test]
// CEP:ID: CS-c150
// CEP:WHAT: Drives the try variants: try_read acquires from Unlocked and ReadHeld, encodes contention as Ok(false) without queueing, try_write acquires from Unlocked and refuses same-owner recursion even in try form, and neither try path ever mutates the writer queue.
// CEP:WHY: design.md 3.5 read-write locks need non-blocking variants; the no-queueing discipline is what keeps a poller from arming the writer-preference policy against itself or inflating the pending count, and keeping the self-deadlock refusal in the try form prevents polling from masking it.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 4-slot writer backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_try_variants_and_no_queue_side_effect.
fn test_rwlock_try_variants_and_no_queue_side_effect() {
    let mut backing = [0u64; WRITER_SLOTS];
    let mut lock = RwLock::new(&mut backing);
    assert!(lock.try_read().unwrap(), "try_read acquires from Unlocked");
    assert!(lock.try_read().unwrap(), "try_read shares read mode");
    assert_eq!(lock.readers(), TWO_READERS);
    assert!(!lock.write_lock(WRITER_X).unwrap(), "a writer queues");
    assert!(
        !lock.try_read().unwrap(),
        "try_read encodes the armed policy as contention"
    );
    assert_eq!(lock.writers_pending(), ONE_WRITER, "try_read never queues");
    let mut free_backing = [0u64; WRITER_SLOTS];
    let mut fresh = RwLock::new(&mut free_backing);
    assert!(
        fresh.try_write(WRITER_X).unwrap(),
        "try_write acquires from Unlocked"
    );
    assert_eq!(fresh.mode(), RwLockMode::WriteHeld { owner: WRITER_X });
    assert!(
        !fresh.try_write(WRITER_Y).unwrap(),
        "foreign try_write is contention"
    );
    assert_eq!(fresh.writers_pending(), 0, "try_write never queues");
    assert!(
        !fresh.try_read().unwrap(),
        "try_read under write-held is contention"
    );
    assert_eq!(
        fresh.try_write(WRITER_X).unwrap_err(),
        SyncError::RwLockHeld,
        "same-owner try_write recursion is refused as self-deadlock"
    );
    assert_eq!(
        fresh.writers_pending(),
        0,
        "the self-deadlock probe never queues"
    );
    assert!(fresh.write_unlock(WRITER_X).unwrap().is_none());
    assert!(fresh.try_read().unwrap());
    assert!(
        !fresh.try_write(WRITER_Y).unwrap(),
        "try_write under read-held is contention"
    );
    assert_eq!(
        fresh.writers_pending(),
        0,
        "the read-held probe never queues either"
    );
    assert_eq!(fresh.readers(), ONE_READER_COUNT);
}
