// CEP:FILE: source/kernel/civ-thread/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the thread manager: lifecycle state-machine totality over symbolic states, identifier fail-closed resolution over the full u64 range, reap-generation closure, stack-validation totality, and the bounded TLS model's exactness and exhaustion.
// CEP:WHY: design.md 3.3 obligations (lifecycle legality, identifier closure, stack validation, bounded TLS) and standards 54.1 (FV prime law) require the properties to be discharged mechanically over symbolic inputs, not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: table capacity is fixed per harness (4 slots), generations are the 48-bit masked u64 field, per-harness unwind bounds are declared via #[kani::unwind] (annotated on every harness), and identifier, state, exit-code, reason, stack, affinity, and TLS inputs are symbolic over their declared ranges. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus the adversarial test matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-thread; recorded central run 2026-12-01 (kani-verifier 0.68.0 / CBMC 6.11.0, 2 vCPU/4 GiB): all five harnesses VERIFIED within the declared bounds, per-harness logs in verification/evidence/kani/ and verdict table central-run-results.tsv; registry entries CS-b12 through CS-b16 in verification/proof-registry.json; not rerun in this review environment (kani not installed here).
// CEP:SECURITY: Harnesses model the TM-3 identifier-forgery adversary with kani::any over the full u64 identifier range and untrusted stack arguments per threat model TM-2.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded central run 2026-12-01; verification/evidence/toolchain.json and verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-thread
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 4-slot tables, one-step lifecycle walks, symbolic states and payloads; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial unit matrix in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the thread manager.
//!
//! Every harness runs against the same source the kernel ships; there is no
//! separate abstract model to drift out of sync. Bounds are declared per
//! harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::block::BlockReason;
use crate::entry::ThreadEntry;
use crate::error::ThreadError;
use crate::id::{ThreadId, GENERATION_MASK};
use crate::stack::{ThreadStack, STACK_ALIGNMENT_BYTES, STACK_PAGE_BYTES};
use crate::state::ThreadState;
use crate::table::{ThreadTable, CANCELLED_EXIT_CODE};

/// Slot capacity used by every harness.
const CAPACITY: usize = 4;
/// Proof stack base: 16-byte aligned and far from the u64 top.
const PROOF_STACK_BASE: u64 = 0x1000_0000;
/// Proof stack size: exactly one page.
const PROOF_STACK_SIZE: u64 = STACK_PAGE_BYTES;
/// Proof owner process id.
const PROOF_OWNER: u64 = 1;
/// Proof affinity mask: CPU zero only.
const PROOF_AFFINITY: u64 = 1;
/// Symbolic-state discriminant tags; Reaped is the catch-all arm.
const EMBRYO_TAG: u8 = 0;
const READY_TAG: u8 = 1;
const RUNNING_TAG: u8 = 2;
const BLOCKED_TAG: u8 = 3;
const EXITED_TAG: u8 = 4;
/// The closed block-reason set, indexed by the symbolic reason discriminant.
const BLOCK_REASONS: [BlockReason; BlockReason::REASON_COUNT as usize] = [
    BlockReason::WaitQueue,
    BlockReason::Mutex,
    BlockReason::CondVar,
    BlockReason::Semaphore,
    BlockReason::Io,
    BlockReason::Futex,
    BlockReason::Other,
];

/// Maps a symbolic discriminant onto the closed block-reason set.
// CEP:WHAT: Converts a symbolic u8 discriminant into one of the seven block reasons.
// CEP:WHY: Kani harnesses need every wait class reachable from one symbolic input; indexing the closed array by the masked discriminant keeps the mapping total and in lockstep with the enum.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over u8 by the modulo index.
// CEP:ASSUMES: BLOCK_REASONS covers the closed variant set exactly once.
// CEP:COST: O(1); one modulo and one index.
// CEP:EVIDENCE: Kani harness proof_thread_state_machine_total.
fn reason_from_disc(disc: u8) -> BlockReason {
    BLOCK_REASONS[(disc % BlockReason::REASON_COUNT) as usize]
}

/// Maps a symbolic discriminant onto the closed lifecycle state set, carrying
/// the symbolic exit code and block reason into the data variants.
// CEP:WHAT: Converts a symbolic u8 discriminant into one of the six lifecycle states with the given payloads.
// CEP:WHY: Kani harnesses need every state reachable from one symbolic input; a total mapping with a Reaped catch-all keeps the predicate proof covering the full product of states.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over u8 by the catch-all arm.
// CEP:ASSUMES: The caller passes a discriminant already reduced modulo the state count when uniform reachability is wanted.
// CEP:COST: O(1); one discriminant comparison chain.
// CEP:EVIDENCE: Kani harness proof_thread_state_machine_total.
fn state_from_disc(disc: u8, exit_code: u64, reason: BlockReason) -> ThreadState {
    match disc {
        EMBRYO_TAG => ThreadState::Embryo,
        READY_TAG => ThreadState::Ready,
        RUNNING_TAG => ThreadState::Running,
        BLOCKED_TAG => ThreadState::Blocked { reason },
        EXITED_TAG => ThreadState::Exited { code: exit_code },
        _ => ThreadState::Reaped,
    }
}

/// Harness: lifecycle totality (crate invariant 1, design.md 3.3): for every
/// resolved thread, source state, and target state, `transition` succeeds
/// exactly when `can_transition` allows it, and a refusal returns
/// IllegalTransition with the entry byte-identical.
///
/// Model bound: 4-slot table; symbolic source and target states over all six
/// lifecycle variants with symbolic exit code and block reason.
// CEP:ID: CS-b12
// CEP:WHAT: Kani harness proving lifecycle totality: transitions succeed exactly when the predicate allows, every illegal transition returns IllegalTransition with the entry unchanged, and no input panics.
// CEP:WHY: The transition predicate is the sole lifecycle authority (design.md 3.3); totality over symbolic states and payloads makes bypassing it or panicking on any state impossible within the model.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the harness installs the symbolic predecessor state directly into the crate-visible slot field, the only deterministic way to reach every state.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-thread; VERIFIED in the recorded central run 2026-12-01 (0 of 704 failed; registry CS-b12; log verification/evidence/kani/proof_thread_state_machine_total.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(16)]
fn proof_thread_state_machine_total() {
    let mut backing = [ThreadEntry::empty(); CAPACITY];
    let mut table = ThreadTable::new(&mut backing).unwrap();
    let stack = ThreadStack::new(PROOF_STACK_BASE, PROOF_STACK_SIZE).unwrap();
    let live = table.spawn(stack, PROOF_OWNER, PROOF_AFFINITY).unwrap();

    let exit_code: u64 = kani::any();
    let reason = reason_from_disc(kani::any());
    let from_raw: u8 = kani::any();
    let to_raw: u8 = kani::any();
    let from_disc: u8 = from_raw % ThreadState::STATE_COUNT;
    let to_disc: u8 = to_raw % ThreadState::STATE_COUNT;
    let from = state_from_disc(from_disc, exit_code, reason);
    let to = state_from_disc(to_disc, exit_code, reason);

    let index = live.slot_index() as usize;
    table.slots[index].state = from;
    let before = table.slots[index];
    let result = table.transition(live, to);

    if from.can_transition(to) {
        assert!(result.is_ok(), "legal transition refused");
        assert_eq!(
            table.slots[index].state, to,
            "legal transition must land on the target"
        );
    } else {
        assert!(matches!(result, Err(ThreadError::IllegalTransition)));
        assert_eq!(
            table.slots[index], before,
            "illegal transition must leave the entry byte-identical"
        );
    }
}

/// Harness: identifier fail-closed resolution (crate invariant 2, threat
/// model TM-3): for every raw u64 identifier, `lookup` returns the live state
/// only for the exact live identifier and a typed classification for every
/// other value; `cancel` through a non-live identifier never mutates.
///
/// Model bound: 4-slot table; one spawned thread; symbolic full-u64 identifier.
// CEP:ID: CS-b13
// CEP:WHAT: Kani harness proving identifier fail-closed resolution: any u64 either resolves to the exact live thread or returns a typed error, and operations through forged identifiers never mutate the table.
// CEP:WHY: design.md 3.3 thread identifier allocator and threat model TM-3: identifier forgery must fail closed with a typed classification, never panic, and never mutate state.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-thread; VERIFIED in the recorded central run 2026-12-01 (0 of 578 failed; registry CS-b13; log verification/evidence/kani/proof_identifier_resolution_fails_closed.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(16)]
fn proof_identifier_resolution_fails_closed() {
    let mut backing = [ThreadEntry::empty(); CAPACITY];
    let mut table = ThreadTable::new(&mut backing).unwrap();
    let stack = ThreadStack::new(PROOF_STACK_BASE, PROOF_STACK_SIZE).unwrap();
    let live = table.spawn(stack, PROOF_OWNER, PROOF_AFFINITY).unwrap();
    let allocated_before = table.allocated_count();

    let forged = ThreadId::from_raw(kani::any());
    match table.lookup(forged) {
        Ok(state) => {
            assert_eq!(forged, live, "only the exact live identifier may resolve");
            assert_eq!(
                state,
                ThreadState::Embryo,
                "a spawned thread starts as Embryo"
            );
        }
        Err(err) => assert!(
            matches!(
                err,
                ThreadError::InvalidTid | ThreadError::TidEmpty | ThreadError::StaleTid
            ),
            "every non-live identifier must fail closed with a typed classification: {err:?}"
        ),
    }

    if forged == live {
        table.cancel(forged).unwrap();
        assert_eq!(table.exit_code(live).unwrap(), CANCELLED_EXIT_CODE);
    } else {
        assert!(table.cancel(forged).is_err(), "forged cancel must fail");
        assert_eq!(
            table.allocated_count(),
            allocated_before,
            "forged cancel must not change the accounting"
        );
    }
}

/// Harness: reap-generation closure (crate invariant 3, design.md 3.3
/// destruction): after exit, destroy, and reap, the old identifier never
/// resolves again, and the fresh allocation reuses the exact slot with the
/// advanced generation while the old identifier classifies as stale.
///
/// Model bound: 4-slot table; one teardown cycle; symbolic exit code and
/// symbolic nonzero respawn affinity.
// CEP:ID: CS-b14
// CEP:WHAT: Kani harness proving reap-generation closure: the reaped identifier never resolves, the fresh allocation reuses the slot with the exact advanced generation, and the old identifier classifies as stale after reuse.
// CEP:WHY: design.md 3.3 thread destruction; the generation-advance mechanism must keep outstanding identifiers stale across slot reuse, mirroring the process manager's revocation contract.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); generation zero at spawn, so one reap advances it to exactly one.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-thread; VERIFIED in the recorded central run 2026-12-01 (0 of 806 failed; registry CS-b14; log verification/evidence/kani/proof_reap_closes_identifier.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(16)]
fn proof_reap_closes_identifier() {
    let mut backing = [ThreadEntry::empty(); CAPACITY];
    let mut table = ThreadTable::new(&mut backing).unwrap();
    let stack = ThreadStack::new(PROOF_STACK_BASE, PROOF_STACK_SIZE).unwrap();
    let tid = table.spawn(stack, PROOF_OWNER, PROOF_AFFINITY).unwrap();
    let exit_code: u64 = kani::any();

    table.exit(tid, exit_code).unwrap();
    assert_eq!(table.exit_code(tid).unwrap(), exit_code);
    table.destroy(tid).unwrap();
    let freed = table.reap(tid).unwrap();
    assert_eq!(freed, tid.slot_index(), "reap must free the exact slot");
    assert!(matches!(table.lookup(tid), Err(ThreadError::TidEmpty)));

    let fresh_stack = ThreadStack::new(PROOF_STACK_BASE, PROOF_STACK_SIZE).unwrap();
    let affinity: u64 = kani::any();
    kani::assume(affinity != 0);
    let fresh = table.spawn(fresh_stack, PROOF_OWNER, affinity).unwrap();
    assert_eq!(
        fresh.slot_index(),
        tid.slot_index(),
        "reuse must take the exact slot"
    );
    assert_eq!(
        fresh.generation(),
        (tid.generation() + 1) & GENERATION_MASK,
        "reuse must advance the generation by exactly one"
    );
    assert!(matches!(table.lookup(tid), Err(ThreadError::StaleTid)));
    assert_eq!(table.lookup(fresh).unwrap(), ThreadState::Embryo);
}

/// Harness: stack-validation totality (crate invariant 4, design.md 3.3
/// thread stack): for every (base, size), `ThreadStack::new` returns Ok only
/// when the base is 16-byte aligned, the size is a nonzero page multiple,
/// and base + size is representable; otherwise the exact matching error.
///
/// Model bound: the full u64 domain for both arguments.
// CEP:ID: CS-b15
// CEP:WHAT: Kani harness proving stack-validation totality: every (base, size) u64 pair is either accepted with all invariants holding (top recorded as base plus size) or rejected with the exact typed error, and no input panics.
// CEP:WHY: design.md 3.3 thread stack validation must be fail-closed over untrusted arguments (threat model TM-2); totality over the full u64 domain makes an accepted-but-invalid or rejected-but-valid stack impossible within the model.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); STACK_ALIGNMENT_BYTES and STACK_PAGE_BYTES are the x86-64 baseline constants.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-thread; VERIFIED in the recorded central run 2026-12-01 (0 of 84 failed; registry CS-b15; log verification/evidence/kani/proof_stack_validation_total.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(16)]
fn proof_stack_validation_total() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let aligned = base % STACK_ALIGNMENT_BYTES == 0;
    let size_valid = size != 0 && size % STACK_PAGE_BYTES == 0;
    let representable = base.checked_add(size).is_some();

    match ThreadStack::new(base, size) {
        Ok(stack) => {
            assert!(
                aligned && size_valid && representable,
                "an accepted stack must satisfy every invariant"
            );
            assert_eq!(stack.base(), base);
            assert_eq!(stack.size(), size);
            assert_eq!(
                stack.top(),
                stack.base() + stack.size(),
                "the stored top must be exactly base plus size"
            );
        }
        Err(ThreadError::StackMisaligned) => assert!(!aligned, "misaligned classification"),
        Err(ThreadError::StackSizeInvalid) => {
            assert!(
                aligned && !size_valid,
                "size classification must follow the alignment check exactly"
            )
        }
        Err(ThreadError::StackOverflow) => assert!(
            aligned && size_valid && !representable,
            "overflow classification must follow the alignment and size checks exactly"
        ),
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}

/// Harness: bounded TLS exactness (design.md 3.3 thread-local storage): for
/// distinct symbolic keys and values, set/get round-trips are exact,
/// exhaustion arrives exactly at TLS_PAIR_CAPACITY distinct keys with no
/// mutation on refusal, replacement works on a full array, and removal
/// restores capacity.
///
/// Model bound: 4-slot table; one spawned thread; five pairwise-distinct
/// symbolic keys and symbolic values.
// CEP:ID: CS-b16
// CEP:WHAT: Kani harness proving the bounded TLS model: exact round-trips, exact exhaustion at the array bound with no mutation on refusal, replacement on a full array, and capacity restored by removal.
// CEP:WHY: design.md 3.3 thread-local storage; the bounded array model's exhaustion must be exact and loud (standards 66.1) so a full store can never silently drop or truncate a pair.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the five keys are pairwise distinct by assumption, the only way exhaustion is reachable.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-thread; VERIFIED in the recorded central run 2026-12-01 (0 of 925 failed; registry CS-b16; log verification/evidence/kani/proof_tls_bounded_and_exact.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(16)]
fn proof_tls_bounded_and_exact() {
    let mut backing = [ThreadEntry::empty(); CAPACITY];
    let mut table = ThreadTable::new(&mut backing).unwrap();
    let stack = ThreadStack::new(PROOF_STACK_BASE, PROOF_STACK_SIZE).unwrap();
    let tid = table.spawn(stack, PROOF_OWNER, PROOF_AFFINITY).unwrap();

    let key_a: u64 = kani::any();
    let key_b: u64 = kani::any();
    let key_c: u64 = kani::any();
    let key_d: u64 = kani::any();
    let key_e: u64 = kani::any();
    let value_a: u64 = kani::any();
    let value_b: u64 = kani::any();
    kani::assume(key_a != key_b);
    kani::assume(key_c != key_a && key_c != key_b);
    kani::assume(key_d != key_a && key_d != key_b && key_d != key_c);
    kani::assume(key_e != key_a && key_e != key_b && key_e != key_c && key_e != key_d);

    table.tls_set(tid, key_a, value_a).unwrap();
    assert_eq!(table.tls_get(tid, key_a).unwrap(), value_a);
    table.tls_set(tid, key_b, value_b).unwrap();
    assert_eq!(table.tls_get(tid, key_b).unwrap(), value_b);
    assert_eq!(
        table.tls_get(tid, key_a).unwrap(),
        value_a,
        "distinct keys must not alias"
    );

    table.tls_set(tid, key_c, value_a).unwrap();
    table.tls_set(tid, key_d, value_b).unwrap();
    let index = tid.slot_index() as usize;
    let before = table.slots[index];

    assert!(
        matches!(
            table.tls_set(tid, key_e, value_a),
            Err(ThreadError::TlsFull)
        ),
        "the fifth distinct key must be refused with TlsFull"
    );
    assert_eq!(
        table.slots[index], before,
        "a refused TLS write must leave the entry byte-identical"
    );
    assert!(
        matches!(table.tls_get(tid, key_e), Err(ThreadError::TlsKeyAbsent)),
        "a never-written key must classify as TlsKeyAbsent"
    );

    table.tls_set(tid, key_a, value_b).unwrap();
    assert_eq!(
        table.tls_get(tid, key_a).unwrap(),
        value_b,
        "replacement must succeed on a full array"
    );

    assert!(
        table.tls_remove(tid, key_a).unwrap(),
        "remove must report the removal"
    );
    assert!(
        matches!(table.tls_get(tid, key_a), Err(ThreadError::TlsKeyAbsent)),
        "the removed key must classify as absent"
    );
    table.tls_set(tid, key_e, value_a).unwrap();
    assert_eq!(
        table.tls_get(tid, key_e).unwrap(),
        value_a,
        "a removal must restore capacity for a new key"
    );
}
