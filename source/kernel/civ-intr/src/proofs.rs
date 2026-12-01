// CEP:FILE: source/kernel/civ-intr/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the line-local interrupt model: vector-allocator uniqueness and reservation totality over bounded claim/free sequences, the nesting bound with transactional refusal, and storm-verdict totality over the seeded window space.
// CEP:WHY: design.md 3.6 vector allocation, nesting, and storm detection are the interrupt subsystem's line-local mandatory properties; standards 54.1 (FV prime law) requires mechanical discharge against the shipped source, not review comments. The table-backed harnesses (identifier fail-closed resolution, deferred FIFO) live in proofs_table.rs under the same bounds discipline.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: three-step operation sequences, u16 nesting depth within NESTING_BOUND, concrete nonzero tokens and masks; symbolic inputs span the full u8 vector space and the full u64 seeded window space; per-harness unwind bounds are declared on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bounds are covered by checked and saturating arithmetic plus the adversarial unit matrix, and that gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness <name> per harness; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the adversarial caller with kani::any over the full vector and window spaces.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0
// CEP:FV-SCRIPT: cargo kani -p civ-intr --harness <name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: three-step sequences, u16 nesting depth within NESTING_BOUND, and the storm window reached through the declared cfg(kani) state witness (line.rs proof_seed_window) because a bounded raise sequence cannot cover the u64 window space; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the saturating arithmetic and the adversarial unit matrix in tests/intr_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the line-local interrupt model.
//!
//! Every harness runs against the same source the kernel ships; there is
//! no separate abstract model to drift out of sync. Bounds are declared
//! per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::IntrError;
use crate::line::{IrqLine, NESTING_BOUND, STORM_THRESHOLD};
use crate::vector::{VectorAllocator, RESERVED_COUNT, VECTOR_WORDS, X86_VECTORS};

/// Steps in every bounded operation sequence.
const PROOF_OPS: usize = 3;

/// Concrete nonzero handler token.
const PROOF_TOKEN: u64 = 1;

/// Concrete nonzero affinity mask.
const PROOF_AFFINITY: u64 = 1;

/// A concrete allocatable vector for line construction.
const PROOF_VECTOR: u8 = crate::vector::RESERVED_LOW;

/// The operation selector value for the free arm.
const OP_FREE: u8 = 0;

/// The operation selector value for the specific-claim arm.
const OP_CLAIM: u8 = 1;

/// Reports whether the shadow multiset holds one vector.
// CEP:WHAT: Probes the bounded shadow multiset for one vector.
// CEP:WHY: The uniqueness harness needs one membership test over the fixed-size shadow without allocation.
// CEP:STATUS: complete
// CEP:FAILURE: none; total, absence reports false.
// CEP:ASSUMES: Shadow slots before the length are the recorded multiset.
// CEP:COST: O(shadow length); at most PROOF_OPS probes.
// CEP:EVIDENCE: harness proof_vector_alloc_unique.
fn shadow_contains(shadow: &[u8], live: usize, vector: u8) -> bool {
    let mut index = 0;
    while index < live {
        if shadow[index] == vector {
            return true;
        }
        index += 1;
    }
    false
}

/// Removes one vector from the shadow multiset by swap-pop.
// CEP:WHAT: Erases one vector from the bounded shadow multiset.
// CEP:WHY: The free arm of the uniqueness harness must keep the shadow in step with the allocator's release.
// CEP:STATUS: complete
// CEP:FAILURE: none; the caller guarantees membership (asserted before the call).
// CEP:ASSUMES: live is at least one when the vector is present.
// CEP:COST: O(shadow length).
// CEP:EVIDENCE: harness proof_vector_alloc_unique.
fn shadow_erase(shadow: &mut [u8], live: usize, vector: u8) {
    let mut index = 0;
    while index < live {
        if shadow[index] == vector {
            shadow[index] = shadow[live - 1];
            return;
        }
        index += 1;
    }
}

/// The shadow depth after one successful nesting step.
// CEP:WHAT: Applies one successful enter or leave to the shadow depth.
// CEP:WHY: The nesting harness's shadow arithmetic stays total: the guarded line operations make the increment below the bound and the decrement above the floor, so the shadow step is exact on every reachable path.
// CEP:STATUS: complete
// CEP:FAILURE: none on reachable paths; the caller invokes this only for an Ok outcome.
// CEP:ASSUMES: A successful enter starts below NESTING_BOUND and a successful leave starts above zero (both proven by the harness assertions).
// CEP:COST: O(1).
// CEP:EVIDENCE: harness proof_nesting_bound.
fn nesting_step_depth(enter_step: bool, depth: u16) -> u16 {
    if enter_step {
        depth + 1
    } else {
        depth - 1
    }
}

/// Drives the symbolic enter/leave round against the shadow depth.
// CEP:WHAT: Runs one bounded symbolic nesting sequence and checks the shadow, the bound, and the refusal classification.
// CEP:WHY: The nesting harness exercises the bound and the floor phases with the same checked sequence helper, so the refusal-at-bound and refusal-at-floor contracts are proven by one code path.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property panics the harness.
// CEP:ASSUMES: The line depth equals the shadow depth at entry.
// CEP:COST: O(PROOF_OPS) symbolic steps.
// CEP:EVIDENCE: harness proof_nesting_bound.
fn nesting_symbolic_steps(line: &mut IrqLine, mut depth: u16) -> u16 {
    for _ in 0..PROOF_OPS {
        let enter_step: bool = kani::any();
        let before = line.nesting_depth();
        let outcome = if enter_step {
            line.enter()
        } else {
            line.leave()
        };
        match outcome {
            Ok(()) => depth = nesting_step_depth(enter_step, depth),
            Err(IntrError::NestingOverflow) => assert!(enter_step && before == NESTING_BOUND),
            Err(IntrError::IllegalTransition) => assert!(!enter_step && before == 0),
            Err(other) => panic!("unexpected error class: {other:?}"),
        }
        assert_eq!(
            line.nesting_depth(),
            depth,
            "the shadow depth must track the line"
        );
        assert!(depth <= NESTING_BOUND, "the nesting bound is unreachable");
    }
    depth
}

/// Harness: over bounded sequences of nondeterministic claims and
/// releases over symbolic u8 vectors, the allocator never hands out one
/// vector twice while live, never hands out or accepts a reserved
/// vector, classifies every refusal exactly, and keeps the population
/// equal to the reservation count plus the live set.
///
/// Model bound: three operations; symbolic vectors over the full u8
/// space; the shadow multiset holds at most three live claims.
// CEP:ID: CS-b32
// CEP:WHAT: Proves vector-allocator uniqueness, reservation totality, refusal-classification exactness, and population accounting over bounded claim/free sequences.
// CEP:WHY: design.md 3.6 vector allocation is the interrupt subsystem's shared resource; a double hand-out would silently alias two devices onto one vector and a reserved leak would corrupt CPU-exception delivery (design.md 3.7 shares the low range).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness proof_vector_alloc_unique; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_vector_alloc_unique() {
    let mut bitmap = [0; VECTOR_WORDS];
    let mut allocator = VectorAllocator::new(&mut bitmap);
    let mut shadow = [0; PROOF_OPS];
    let mut live = 0;
    assert_eq!(
        allocator.allocated_count(),
        RESERVED_COUNT,
        "the fresh allocator holds exactly the reservation"
    );
    let mut step = 0;
    while step < PROOF_OPS {
        let operation: u8 = kani::any();
        let vector: u8 = kani::any();
        if operation == OP_FREE {
            let outcome = allocator.free(vector);
            shadow_free_round(&mut shadow, &mut live, vector, outcome);
        } else if operation == OP_CLAIM {
            let outcome = allocator.allocate_specific(vector);
            shadow_claim_round(&allocator, &mut shadow, &mut live, vector, outcome);
        } else {
            match allocator.allocate() {
                Some(vector) => {
                    assert!(
                        !VectorAllocator::is_reserved(vector),
                        "an allocated vector is never reserved"
                    );
                    assert!(
                        !shadow_contains(&shadow, live, vector),
                        "no vector is handed out twice while live"
                    );
                    assert!(allocator.is_taken(vector));
                    shadow[live] = vector;
                    live += 1;
                }
                None => assert_eq!(allocator.allocated_count(), X86_VECTORS),
            }
        }
        assert_eq!(
            allocator.allocated_count(),
            RESERVED_COUNT + live as u32,
            "the population is the reservation plus the live set"
        );
        step += 1;
    }
}

/// Checks one free outcome against the shadow multiset and updates it.
// CEP:WHAT: Classifies one allocator free result and mutates the shadow only on success.
// CEP:WHY: Splitting the round keeps the uniqueness harness body under the statement ceiling while keeping every classification assertion in one auditable place.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property panics the harness.
// CEP:ASSUMES: The shadow and the allocator agree before the call.
// CEP:COST: O(shadow length).
// CEP:EVIDENCE: harness proof_vector_alloc_unique.
fn shadow_free_round(
    shadow: &mut [u8],
    live: &mut usize,
    vector: u8,
    outcome: Result<(), IntrError>,
) {
    match outcome {
        Ok(()) => {
            assert!(
                !VectorAllocator::is_reserved(vector),
                "a released vector is never reserved"
            );
            assert!(
                shadow_contains(shadow, *live, vector),
                "a released vector was live"
            );
            shadow_erase(shadow, *live, vector);
            *live -= 1;
        }
        Err(IntrError::VectorReserved) => assert!(VectorAllocator::is_reserved(vector)),
        Err(IntrError::VectorNotAllocated) => {
            assert!(!VectorAllocator::is_reserved(vector));
            assert!(!shadow_contains(shadow, *live, vector));
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}

/// Checks one specific-claim outcome against the shadow multiset and updates it.
// CEP:WHAT: Classifies one allocator specific-claim result and mutates the shadow only on success.
// CEP:WHY: The twin of the free round for the claim arm; one auditable classification site.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property panics the harness.
// CEP:ASSUMES: The shadow and the allocator agree before the call.
// CEP:COST: O(shadow length).
// CEP:EVIDENCE: harness proof_vector_alloc_unique.
fn shadow_claim_round(
    allocator: &VectorAllocator,
    shadow: &mut [u8],
    live: &mut usize,
    vector: u8,
    outcome: Result<(), IntrError>,
) {
    match outcome {
        Ok(()) => {
            assert!(
                !VectorAllocator::is_reserved(vector),
                "a claimed vector is never reserved"
            );
            assert!(
                !shadow_contains(shadow, *live, vector),
                "no vector is handed out twice while live"
            );
            shadow[*live] = vector;
            *live += 1;
        }
        Err(IntrError::VectorReserved) => assert!(VectorAllocator::is_reserved(vector)),
        Err(IntrError::VectorInUse) => {
            assert!(!VectorAllocator::is_reserved(vector));
            assert!(shadow_contains(shadow, *live, vector));
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}

/// Harness: over a saturated prefix, a bounded symbolic suffix, a full
/// drain, and a second symbolic suffix, the nesting depth never exceeds
/// `NESTING_BOUND`, the refusal at the bound and at the floor are
/// classified exactly, and every refusal leaves the depth unchanged.
///
/// Model bound: deterministic drives to the bound and to the floor, plus
/// two three-step symbolic sequences.
// CEP:ID: CS-b33
// CEP:WHAT: Proves the nesting bound, the refusal classifications, and refusal transactionality over bounded enter/leave sequences.
// CEP:WHY: design.md 3.6 interrupt nesting is bounded so a line under a storm cannot grow an unbounded handler stack; the bound must be mechanically unreachable, not documented.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness proof_nesting_bound; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(48)]
fn proof_nesting_bound() {
    let mut line = IrqLine::new(PROOF_VECTOR, PROOF_TOKEN, PROOF_AFFINITY, false).unwrap();
    let mut depth: u16 = 0;
    while depth < NESTING_BOUND {
        line.enter().unwrap();
        depth += 1;
    }
    depth = nesting_symbolic_steps(&mut line, depth);
    while depth > 0 {
        line.leave().unwrap();
        depth -= 1;
    }
    depth = nesting_symbolic_steps(&mut line, depth);
    assert_eq!(
        line.nesting_depth(),
        depth,
        "the shadow depth tracks the line at exit"
    );
}

/// Harness: the storm verdict is total (no panic for any seeded window
/// state) and equals the threshold comparison; bounded
/// advance/record sequences keep the verdict equal to the shadow
/// specification.
///
/// Model bound: symbolic u64 seeded window; three symbolic
/// advance-or-record steps.
// CEP:ID: CS-b35
// CEP:WHAT: Proves storm-verdict totality over the full u64 window space and the verdict's equality with the threshold specification over bounded advance/record sequences.
// CEP:WHY: design.md 3.6 interrupt storm detection is a safety mechanism; a verdict that panics on some counter state would take the kernel down at the exact moment the storm needs mitigation.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the window seed uses the declared cfg(kani) state witness.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness proof_storm_verdict_total; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_storm_verdict_total() {
    let mut line = IrqLine::new(PROOF_VECTOR, PROOF_TOKEN, PROOF_AFFINITY, false).unwrap();
    let seeded: u64 = kani::any();
    line.proof_seed_window(seeded);
    assert_eq!(
        line.storm(),
        seeded >= STORM_THRESHOLD,
        "the verdict is exactly the threshold comparison"
    );
    let mut shadow = seeded;
    let mut step = 0;
    while step < PROOF_OPS {
        let advance: bool = kani::any();
        if advance {
            line.advance_window();
            shadow = 0;
        } else {
            line.record_delivery();
            shadow = shadow.saturating_add(1);
        }
        assert_eq!(
            line.storm(),
            shadow >= STORM_THRESHOLD,
            "the verdict tracks the shadow specification"
        );
        step += 1;
    }
}
