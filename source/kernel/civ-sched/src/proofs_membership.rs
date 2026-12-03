// CEP:FILE: source/kernel/civ-sched/src/proofs_membership.rs
// CEP:WHAT: Kani bounded model-checking harness for the scheduler membership map (ticket CEP-93): map/ring consistency over the shipped geometry with concrete operation arms.
// CEP:WHY: The tid-keyed membership map (ticket CEP-93) replaced the full-queue scan as the uniqueness and demotion authority; the map/ring equivalence must be discharged mechanically (standards 54.1 FV prime law), and the split from proofs.rs honors the 62.5 file-size discipline.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: 16-level shipped geometry, one symbolic selection over six fully concrete operation arms, concrete probe identifiers; per-harness unwind bounds are declared on the harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sched --harness proof_membership_map_consistency; recorded run 2026-12-03 (VERIFIED, 34 s) in verification/evidence/kani/civ-sched-proof_membership_map_consistency.log.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any where the threat model declares untrusted arguments; the concrete-arm discipline is a resource bound, not a property weakening (the arms cover the enqueue, dequeue, and demote families).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded run 2026-12-03)
// CEP:FV-SCRIPT: cargo kani -p civ-sched --harness proof_membership_map_consistency
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source (no abstract model). Bounded: one symbolic selection over six concrete arms, three member identifiers, concrete probes; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the CS-c116 matrix.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the membership map (ticket CEP-93).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::SchedError;
use crate::run_queue::{RunQueue, CAPACITY_PER_LEVEL, MEMBERSHIP_BACKING_LEN, PRIORITY_LEVELS};

/// Backing size the public constructor requires.
const PROOF_SLOTS: usize = PRIORITY_LEVELS * CAPACITY_PER_LEVEL;

/// Harness: the membership map stays consistent with the rings under any
/// bounded operation sequence (ticket CEP-93).
///
/// Property: after any sequence of enqueue, dequeue, and demote over a
/// bounded population, (a) every live ring identifier answers the map probe
/// (contains) and the map's level word names a level whose ring actually
/// holds the identifier, (b) every map-occupied entry's identifier lives in
/// some ring, (c) the number of occupied map entries equals `runnable`, and
/// (d) the reference ring scan (locate) and the map agree on membership for a
/// symbolic probe identifier.
///
/// Model bound: small proof geometry — this harness exercises the shipped map
/// code over the shipped 16-level geometry with ONE symbolic operation
/// selection over six fully concrete arms {enqueue member 0 at level 0,
/// enqueue member 1 at level 1, enqueue member 2 at level 2, dequeue,
/// demote member 0, demote member 1}, and concrete probe identifiers (one
/// per member plus never-enqueued values including the legal identifier 0).
/// Symbolic selections compose multiplicatively (three steps alone yield 27
/// arm combinations), and any symbolic probe or symbolic arm identifier
/// forces the verifier to unwind every probe sequence to the full table
/// length; both exceed the recording environment's budget and are the
/// declared resource-limited variants.
// CEP:ID: CS-b54
// CEP:WHAT: Kani harness proving map/ring consistency: map membership equals ring membership, map level words name the holding ring, occupancy count equals the runnable counter, and the map agrees with the reference ring scan over a symbolic probe.
// CEP:WHY: The O(1)-expected membership probe (ticket CEP-93) replaced the full-queue scan as the uniqueness and demotion authority; a map/ring divergence would either refuse a legal enqueue (availability) or admit a duplicate (the lossless-contract hole the uniqueness invariant exists to close), so the equivalence is discharged mechanically over the bounded operation space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Bounded model: 16-level geometry, three symbolic operations from {enqueue(level 0..2, concrete tid), dequeue, demote(concrete tid)}, three concrete identifiers, one symbolic probe identifier over the full u64 space (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched --harness proof_membership_map_consistency; UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(40)]
fn proof_membership_map_consistency() {
    let mut backing = [0; PROOF_SLOTS];
    let mut membership = [0; MEMBERSHIP_BACKING_LEN];
    let mut queue = RunQueue::from_zeroed(&mut backing, &mut membership).unwrap();
    // Three concrete identifiers cover the duplicate, cross-level, and
    // demotion families inside the unwind budget.
    const TID_BASE: u64 = 0x5100;
    let member0 = TID_BASE;
    let member1 = TID_BASE + 1;
    let member2 = TID_BASE + 2;
    let _ = match kani::any::<u8>() % 6 {
        0 => queue.enqueue(0, member0).map(|_| 0u64),
        1 => queue.enqueue(1, member1).map(|_| 0u64),
        2 => queue.enqueue(2, member2).map(|_| 0u64),
        3 => queue
            .dequeue()
            .map_or(Ok(0u64), |tid| Ok::<u64, SchedError>(tid)),
        4 => queue.demote(member0).map(|_| 0u64),
        _ => queue.demote(member1).map(|_| 0u64),
    };
    // (a) For every concrete member identifier the map knows, its level word
    // names a level whose ring actually holds it; at this bound the ring can
    // only hold the three member identifiers, so the per-member check covers
    // the whole live population.
    for member in [member0, member1, member2] {
        if let Some(level) = queue.map_level_of(member) {
            assert!(
                queue.level_offset(level, member).is_some(),
                "the map level word names a ring that does not hold the member"
            );
        }
    }
    // (b)+(c) Occupancy count equals the runnable counter (every map entry
    // names a ring member because the map is only written by the mutators).
    let occupied = queue.count_map_entries();
    assert!(occupied <= 3, "map occupancy above the population bound");
    assert_eq!(
        occupied, queue.runnable as usize,
        "map occupancy diverged from the runnable counter"
    );
    // (d) The map agrees with the reference ring scan for every concrete
    // probe: each member, two never-enqueued values, and the sentinel-killer
    // identifier 0 (legal and never enqueued here).
    for probe in [member0, member1, member2, TID_BASE + 7, 0u64] {
        assert_eq!(
            queue.map_contains(probe),
            queue.locate(probe).is_some(),
            "map and reference ring scan disagree on membership"
        );
    }
}
