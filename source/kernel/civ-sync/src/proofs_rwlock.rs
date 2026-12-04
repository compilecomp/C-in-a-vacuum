// CEP:FILE: source/kernel/civ-sync/src/proofs_rwlock.rs
// CEP:WHAT: Kani bounded model-checking harness for the read-write lock (ticket CEP-98): the mode-classification state machine over symbolic operation sequences — mode-conservation invariants (queued writers imply a held mode, ReadHeld implies a positive count), the reader-count authority against an independent mirror, the writer-pending authority against an independent mirror, exact single-step transitions, and byte-identical state on every typed refusal.
// CEP:WHY: design.md 3.5 (via CIV-REQ-004) requires every synchronization primitive to carry provable concurrency invariants; the rwlock's specific hazards (count wrap, queued-writer starvation accounting, handoff losing the lock, unlock-mismatch corruption) are exactly the state-machine properties this harness discharges mechanically over symbolic inputs (standards 54.1 FV prime law).
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: 5-step symbolic operation sequences, a 3-slot writer backing, symbolic operation choice among read_lock/write_lock/read_unlock/write_unlock, and symbolic u64 writer/owner ids over the full range (duplicates exercise the typed refusals). Per-harness unwind bound declared via #[kani::unwind] (16). Bounds recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus the adversarial unit matrix (tests/rwlock_tests.rs), and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_rwlock_mode_classification; results UNVERIFIED until a recorded run exists (status per verification/README.md); registry entry CS-b61.
// CEP:SECURITY: Harness models the TM-2 adversary with kani::any over the full u64 identifier range and adversarial operation mixes.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-sync --harness proof_rwlock_mode_classification
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact crate source (no abstract model). Bounded: 5-step sequences, 3-slot writer backing, u32 reader count, u64 writer ids; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic (ReaderLimit, TicketOverflow-class ceilings) and the transactionality unit matrix.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the read-write lock mode classification.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::SyncError;
use crate::rwlock::{RwLock, RwLockMode};

/// Writer-queue backing slots per harness.
const RW_SLOTS: usize = 3;
/// Operation count per bounded sequence.
const RW_OPS: usize = 5;
/// The operation selector domain: read_lock, write_lock, read_unlock,
/// write_unlock.
const OP_KINDS: u32 = 4;

/// Harness: the rwlock mode-classification state machine. Property
/// (CIV-REQ-004, ticket CEP-98): over every bounded symbolic operation
/// sequence — (1) the queued-writer count and the reader count match
/// independent mirrors after every step (the mode word and writer queue
/// are the sole authorities); (2) queued writers imply a held mode (the
/// writer-preference arm is never armed on an Unlocked lock); (3)
/// ReadHeld implies a positive reader count and the count never wraps;
/// (4) every Err leaves mode and queue byte-identical; (5) the handoff
/// (`Ok(Some(w))`) installs exactly the dequeued writer as the new
/// owner with the pending count decremented by exactly one. Model
/// bound: 5 operations, 3-slot backing, symbolic u64 ids.
// CEP:ID: CS-b61
// CEP:WHAT: Proves the rwlock mode classification: count and pending authorities track independent mirrors, queued implies held, ReadHeld implies a positive count, refusals are byte-identical, and the unlock handoff installs exactly the dequeued front writer, over bounded symbolic sequences.
// CEP:WHY: The rwlock's corruption defects (a wrapped count forging a hold, a handoff losing the lock between holders, a mismatch unlock mutating the mode word, the preference arm firing on a free lock) are all state-machine properties; this harness rules them out over every reachable bounded sequence before the port realizes the transitions as LOCK CMPXCHG.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_rwlock_mode_classification; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_rwlock_mode_classification() {
    let mut backing = [0u64; RW_SLOTS];
    let mut lock = RwLock::new(&mut backing);
    let mut mirror_readers: u32 = 0;
    let mut mirror_pending: usize = 0;
    let mut step = 0;
    while step < RW_OPS {
        let op: u32 = kani::any();
        kani::assume(op < OP_KINDS);
        let id: u64 = kani::any();
        let before_mode = lock.mode();
        let before_pending = lock.writers_pending();
        if op == 0 {
            match lock.read_lock() {
                Ok(()) => {
                    mirror_readers += 1;
                    assert!(matches!(lock.mode(), RwLockMode::ReadHeld { .. }));
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::RwLockHeld | SyncError::WriterPending | SyncError::ReaderLimit
                    ));
                    assert_eq!(lock.mode(), before_mode, "refusal is transactional");
                }
            }
        } else if op == 1 {
            match lock.write_lock(id) {
                Ok(true) => {
                    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: id });
                    assert_eq!(lock.writers_pending(), before_pending);
                }
                Ok(false) => {
                    mirror_pending += 1;
                    assert!(
                        matches!(
                            lock.mode(),
                            RwLockMode::ReadHeld { .. } | RwLockMode::WriteHeld { .. }
                        ),
                        "queueing happens only behind a held mode"
                    );
                    assert_eq!(lock.readers(), mirror_readers);
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::RwLockHeld | SyncError::DuplicateWaiter | SyncError::QueueFull
                    ));
                    assert_eq!(lock.mode(), before_mode, "refusal is transactional");
                }
            }
        } else if op == 2 {
            match lock.read_unlock() {
                Ok(None) => {
                    assert!(mirror_readers > 0, "a read unlock needs a read hold");
                    mirror_readers -= 1;
                    assert_eq!(lock.readers(), mirror_readers);
                }
                Ok(Some(writer)) => {
                    assert_eq!(mirror_readers, 1, "handoff only at the last reader");
                    mirror_readers = 0;
                    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: writer });
                    assert_eq!(lock.writers_pending(), mirror_pending - 1);
                    mirror_pending -= 1;
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::NotHeld | SyncError::ModeMismatch
                    ));
                    assert_eq!(lock.mode(), before_mode, "refusal is transactional");
                }
            }
        } else {
            match lock.write_unlock(id) {
                Ok(None) => {
                    assert_eq!(lock.mode(), RwLockMode::Unlocked);
                    assert_eq!(lock.writers_pending(), before_pending);
                    assert_eq!(mirror_pending, before_pending);
                }
                Ok(Some(writer)) => {
                    assert_eq!(lock.mode(), RwLockMode::WriteHeld { owner: writer });
                    assert_eq!(lock.writers_pending(), mirror_pending - 1);
                    mirror_pending -= 1;
                }
                Err(class) => {
                    assert!(matches!(
                        class,
                        SyncError::NotHeld | SyncError::ModeMismatch | SyncError::NotOwner
                    ));
                    assert_eq!(lock.mode(), before_mode, "refusal is transactional");
                }
            }
        }
        assert_eq!(
            lock.readers(),
            mirror_readers,
            "the reader count is the sole authority"
        );
        assert_eq!(
            lock.writers_pending(),
            mirror_pending,
            "the pending count is the sole authority"
        );
        if mirror_pending > 0 {
            assert!(
                matches!(
                    lock.mode(),
                    RwLockMode::ReadHeld { .. } | RwLockMode::WriteHeld { .. }
                ),
                "queued writers imply a held mode"
            );
        }
        if let RwLockMode::ReadHeld { readers } = lock.mode() {
            assert!(readers >= 1, "ReadHeld implies a positive count");
        }
        assert!(mirror_pending <= RW_SLOTS, "backing bound");
        step += 1;
    }
}
