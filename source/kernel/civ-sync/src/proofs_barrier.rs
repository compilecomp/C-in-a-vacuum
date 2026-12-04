// CEP:FILE: source/kernel/civ-sync/src/proofs_barrier.rs
// CEP:WHAT: Kani bounded model-checking harness for the barrier (ticket CEP-98): generation conservation over symbolic wait sequences — every successful wait is either parked in the current generation or completed a full parties-sized generation, exactly one leader per release, the arrival threshold bound holds, the wake set drains in arrival order, and every typed refusal leaves arrivals and generation unchanged.
// CEP:WHY: design.md 3.5 (via CIV-REQ-004) requires provable synchronization semantics; a barrier's correctness is exactly its accounting (no generation completes without N arrivals, no arrival counts twice, the leader is unique), and the conservation law total_waits == generation * parties + parked is the single equation that pins all of it over symbolic sequences.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: symbolic party count in 1..=3, a 2-slot arrival backing, 5-step symbolic wait sequences with symbolic u64 tids over the full range (duplicates exercise the DuplicateWaiter refusals), and a 2-slot leader release buffer. Per-harness unwind bound declared via #[kani::unwind] (16). Bounds recorded in verification/proof-registry.json; properties beyond the bound are covered by the adversarial unit matrix (tests/barrier_tests.rs), and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_barrier_generation_conservation; results UNVERIFIED until a recorded run exists (status per verification/README.md); registry entry CS-b62.
// CEP:SECURITY: Harness models the TM-2 adversary with kani::any over the full u64 tid range (duplicate arrivals) and adversarial party counts.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-sync --harness proof_barrier_generation_conservation
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact crate source (no abstract model). Bounded: parties <= 3, 5-step sequences, 2-slot arrival backing, u64 generation counter (the u64::MAX ceiling is host-pinned by the transactionality matrix through the state-restoration test geometry); unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic and the unit matrices.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the barrier generation conservation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::barrier::Barrier;
use crate::error::SyncError;

/// Arrival backing slots per harness (the parties-1 maximum at parties 3).
const BARRIER_SLOTS: usize = 2;
/// Wait count per bounded sequence.
const BARRIER_WAITS: usize = 5;
/// The symbolic party-count domain: 1, 2, or 3.
const MAX_PARTIES: usize = 3;

/// Harness: barrier generation conservation. Property (CIV-REQ-004,
/// ticket CEP-98): over every bounded symbolic wait sequence with a
/// symbolic party count in 1..=3 — (1) conservation: successful waits ==
/// generation * parties + parked arrivals after every step; (2) exactly
/// one leader per generation advance (leaders == generation); (3) parked
/// arrivals never exceed parties - 1; (4) the leader's wake set is
/// exactly the parked ids in arrival order; (5) every Err leaves
/// arrivals and generation unchanged; (6) no panic. Model bound: 5
/// waits, 2-slot backing, symbolic u64 tids.
// CEP:ID: CS-b62
// CEP:WHAT: Proves the barrier conservation law: successful waits decompose exactly into parties-sized completed generations plus the currently parked arrivals, with one leader per release, the threshold bound, the FIFO wake set, and transactional refusals, over bounded symbolic sequences.
// CEP:WHY: The rendezvous contract (nobody passes until all N arrive) and the reuse contract (stale epochs never validate) both reduce to the conservation law and the unique leader; pinning them over every bounded sequence is what lets the scheduler side treat a barrier release as an exact, wake-complete event.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_barrier_generation_conservation; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_barrier_generation_conservation() {
    let parties: usize = kani::any();
    kani::assume(parties >= 1);
    kani::assume(parties <= MAX_PARTIES);
    let mut backing = [0u64; BARRIER_SLOTS];
    let mut barrier = match Barrier::new(parties, &mut backing) {
        Ok(barrier) => barrier,
        Err(class) => panic!("a validated party count must construct: {class:?}"),
    };
    let mut mirror: [u64; BARRIER_SLOTS] = [0; BARRIER_SLOTS];
    let mut mirror_len: usize = 0;
    let mut leaders: u64 = 0;
    let mut ok_waits: u64 = 0;
    let mut step = 0;
    while step < BARRIER_WAITS {
        let tid: u64 = kani::any();
        let mut released = [0u64; BARRIER_SLOTS];
        let generation_before = barrier.generation();
        let waiting_before = barrier.waiting();
        match barrier.wait(tid, &mut released) {
            Ok(outcome) => {
                ok_waits += 1;
                if outcome.is_leader() {
                    leaders += 1;
                    assert_eq!(leaders, barrier.generation(), "one leader per release");
                    assert_eq!(
                        waiting_before,
                        parties - 1,
                        "the leader is exactly the parties-th arrival"
                    );
                    let mut index = 0;
                    while index < waiting_before {
                        assert_eq!(
                            released[index], mirror[index],
                            "the wake set is the arrival order"
                        );
                        index += 1;
                    }
                    assert_eq!(barrier.waiting(), 0, "the release drains the arrivals");
                    mirror_len = 0;
                    assert_eq!(
                        outcome.epoch(),
                        barrier.generation() - 1,
                        "the leader returns the released epoch"
                    );
                } else {
                    assert_eq!(mirror_len, waiting_before);
                    mirror[mirror_len] = tid;
                    mirror_len += 1;
                    assert_eq!(barrier.waiting(), mirror_len);
                    assert_eq!(
                        outcome.epoch(),
                        barrier.generation(),
                        "a parked arrival syncs on the filling generation"
                    );
                }
            }
            Err(class) => {
                assert!(matches!(
                    class,
                    SyncError::DuplicateWaiter | SyncError::QueueFull | SyncError::InvalidArgument
                ));
                assert_eq!(barrier.generation(), generation_before);
                assert_eq!(barrier.waiting(), waiting_before);
            }
        }
        assert!(
            barrier.waiting() <= parties - 1,
            "the arrival threshold bound"
        );
        assert_eq!(
            ok_waits,
            barrier.generation() * parties as u64 + barrier.waiting() as u64,
            "wait conservation"
        );
        assert_eq!(leaders, barrier.generation());
        step += 1;
    }
}
