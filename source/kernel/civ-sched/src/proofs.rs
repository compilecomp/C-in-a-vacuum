// CEP:FILE: source/kernel/civ-sched/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the scheduler queue model: enqueue/dequeue conservation, strict-priority dominance over symbolic queue states, boost multiset conservation, ring arithmetic capacity invariants over reachable and corrupted metadata, the exact totality of the on_tick decision, and the membership map's consistency with the rings (ticket CEP-93).
// CEP:WHY: design.md 3.4 and CIV-REQ-004/005 make priority dominance, bounded starvation, and panic freedom over untrusted inputs mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source, not a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: every harness builds the full PRIORITY_LEVELS * CAPACITY_PER_LEVEL slot backing required by the public constructor; operation sequences are bounded to PROOF_OPS or PROOF_ENTRIES (3) steps; symbolic levels span the full u8 range where the fail-closed arm is part of the property; per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sched; recorded central run 2026-12-01 (kani-verifier 0.68.0 / CBMC 6.11.0, 2 vCPU/4 GiB): proof_on_tick_total_and_exact VERIFIED (registry CS-b21); proof_enqueue_dequeue_conservation, proof_priority_dominance, proof_boost_conserves_multiset, and proof_ring_arithmetic_capacity_invariants RUN RESOURCE-LIMITED (properties not established by that run and not claimed; registry CS-b17 through CS-b20); per-harness logs and verdict table central-run-results.tsv under verification/evidence/kani/; not rerun in this review environment (kani not installed here).
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over full u8/u16/u64 ranges where the threat model (security/threat_model.md) declares untrusted arguments.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded central run 2026-12-01; verification/evidence/toolchain.json and verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-sched
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: operation sequences at most 3 steps, queues hold at most 3 symbolic threads, ring metadata corruption targets one level, and the on_tick harness is total over all u8 x u16 pairs; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/sched_tests.rs and by the runtime bounds checks.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the scheduler queue model.
//!
//! Every harness runs against the same source the kernel ships (no abstract
//! model); bounds are declared per harness and registered in the registry.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::decision::{on_tick, Decision, QUANTUM};
use crate::error::SchedError;
use crate::run_queue::{RunQueue, CAPACITY_PER_LEVEL, MEMBERSHIP_BACKING_LEN, PRIORITY_LEVELS};

/// Backing size the public constructor requires.
const PROOF_SLOTS: usize = PRIORITY_LEVELS * CAPACITY_PER_LEVEL;
/// Operations in the bounded conservation sequence.
const PROOF_OPS: usize = 3;
/// Threads in the bounded population harnesses.
const PROOF_ENTRIES: usize = 3;

/// First shadow slot holding the identifier, or the shadow length when absent.
// CEP:WHAT: Finds the first shadow slot holding a thread identifier, or returns the shadow length when absent.
// CEP:WHY: The conservation and boost harnesses need one membership probe over the fixed-size shadow multiset without allocation.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function; absence is reported as the length sentinel.
// CEP:ASSUMES: Shadow slots before the length are the recorded multiset.
// CEP:COST: O(shadow length); at most PROOF_OPS or PROOF_ENTRIES probes.
// CEP:EVIDENCE: harnesses proof_enqueue_dequeue_conservation and proof_boost_conserves_multiset.
fn shadow_position(shadow: &[u64], tid: u64) -> usize {
    let mut index = 0;
    while index < shadow.len() {
        if shadow[index] == tid {
            return index;
        }
        index += 1;
    }
    shadow.len()
}
/// The shadow level of a recorded identifier, or None when absent.
// CEP:WHAT: Looks up the recorded level of a thread identifier in the dominance shadow.
// CEP:WHY: The dominance harness must map every dequeued identifier back to its enqueue level to check the drain order.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function; absence is reported as None.
// CEP:ASSUMES: Recorded identifiers are distinct (the queue rejects duplicate enqueues).
// CEP:COST: O(shadow length).
// CEP:EVIDENCE: harness proof_priority_dominance.
fn shadow_level(ids: &[u64], levels: &[u8], tid: u64) -> Option<u8> {
    let mut index = 0;
    while index < ids.len() {
        if ids[index] == tid {
            return Some(levels[index]);
        }
        index += 1;
    }
    None
}
/// Harness: enqueue/dequeue conservation. For any sequence of at most
/// PROOF_OPS nondeterministic enqueue or dequeue operations over symbolic
/// levels and identifiers, every dequeued identifier was previously
/// enqueued, the full drain returns exactly the queued multiset once each,
/// and nothing is lost or duplicated.
///
/// Model bound: 3 operations, full 1024-slot backing, symbolic u8 level over
/// the complete range (the fail-closed arm included), symbolic u64
/// identifiers (duplicates model the DuplicateThread rejection).
// CEP:ID: CS-b17
// CEP:WHAT: Proves enqueue/dequeue conservation: no loss, no duplication, within the declared bound.
// CEP:WHY: Discharges the no-loss/no-duplication obligation of design.md 3.4 runnable queues over adversarial operation sequences (CIV-REQ-004).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched; RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (equation size of the fixed 16x64 geometry exceeds the solver budget; property NOT established by that run and not claimed; registry CS-b17; log verification/evidence/kani/proof_enqueue_dequeue_conservation.log); rerun on a larger runner to discharge; not rerun in this review environment.
#[kani::proof]
#[kani::unwind(24)]
fn proof_enqueue_dequeue_conservation() {
    let mut backing = [0; PROOF_SLOTS];
    let mut membership = [0; MEMBERSHIP_BACKING_LEN];
    let mut queue = RunQueue::from_zeroed(&mut backing, &mut membership).unwrap();
    let mut shadow = [0; PROOF_OPS];
    let mut shadow_len = 0usize;

    let mut step = 0;
    while step < PROOF_OPS {
        let enqueue_step: bool = kani::any();
        let level: u8 = kani::any();
        let tid: u64 = kani::any();
        if enqueue_step {
            if queue.enqueue(level, tid).is_ok() {
                shadow[shadow_len] = tid;
                shadow_len += 1;
            }
        } else if let Some(popped) = queue.dequeue() {
            let position = shadow_position(&shadow[..shadow_len], popped);
            assert!(
                position < shadow_len,
                "dequeued a thread that was never enqueued"
            );
            shadow[position] = shadow[shadow_len - 1];
            shadow_len -= 1;
        }
        step += 1;
    }
    while let Some(popped) = queue.dequeue() {
        let position = shadow_position(&shadow[..shadow_len], popped);
        assert!(
            position < shadow_len,
            "drain returned a thread that was never enqueued"
        );
        shadow[position] = shadow[shadow_len - 1];
        shadow_len -= 1;
    }
    assert_eq!(
        shadow_len, 0,
        "an enqueued thread was lost (never returned by the queue)"
    );
    assert_eq!(
        queue.runnable_count(),
        0,
        "queue reports runnable threads after the full drain"
    );
}

/// Harness: priority dominance. After at most PROOF_ENTRIES enqueues at
/// symbolic levels, draining the queue returns the exact enqueued multiset
/// and the level sequence of the drain is non-decreasing, which is exactly
/// the property that a lower level is never served while any higher level
/// is non-empty.
///
/// Model bound: 3 threads, full 1024-slot backing, symbolic levels and
/// identifiers; enqueue rejections over a sparse queue are asserted to be
/// only the range and duplicate classes.
// CEP:ID: CS-b18
// CEP:WHAT: Proves strict-priority drain: the shadow level sequence of a full drain is non-decreasing and the multiset is exact.
// CEP:WHY: Discharges the design.md 3.4 priority-management obligation over symbolic queue states (CIV-REQ-004), which is also a premise of the documented starvation bound.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched; RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (equation size of the fixed 16x64 geometry exceeds the solver budget; property NOT established by that run and not claimed; registry CS-b18; log verification/evidence/kani/proof_priority_dominance.log); rerun on a larger runner to discharge; not rerun in this review environment.
#[kani::proof]
#[kani::unwind(24)]
fn proof_priority_dominance() {
    let mut backing = [0; PROOF_SLOTS];
    let mut membership = [0; MEMBERSHIP_BACKING_LEN];
    let mut queue = RunQueue::from_zeroed(&mut backing, &mut membership).unwrap();
    let mut ids = [0; PROOF_ENTRIES];
    let mut levels = [0; PROOF_ENTRIES];
    let mut entries = 0usize;

    let mut step = 0;
    while step < PROOF_ENTRIES {
        let level: u8 = kani::any();
        let tid: u64 = kani::any();
        let outcome = queue.enqueue(level, tid);
        if outcome.is_ok() {
            ids[entries] = tid;
            levels[entries] = level;
            entries += 1;
        } else {
            // With at most PROOF_ENTRIES threads queued and per-level capacity
            // at CAPACITY_PER_LEVEL, only the range and duplicate classes can
            // reject an enqueue on this sparse queue.
            assert!(
                matches!(
                    outcome,
                    Err(SchedError::LevelOutOfRange) | Err(SchedError::DuplicateThread)
                ),
                "enqueue rejection class is wrong for a sparse queue"
            );
        }
        step += 1;
    }

    let mut drained = 0usize;
    let mut previous: u8 = 0;
    while drained < entries {
        let popped = match queue.dequeue() {
            Some(tid) => tid,
            None => panic!("queue drained before every enqueued thread was returned"),
        };
        let level = match shadow_level(&ids[..entries], &levels[..entries], popped) {
            Some(level) => level,
            None => panic!("dequeued a thread outside the shadow population"),
        };
        assert!(
            drained == 0 || level >= previous,
            "dequeue served a lower level while a higher level was non-empty"
        );
        previous = level;
        drained += 1;
    }
    assert!(
        queue.dequeue().is_none(),
        "queue is not empty after the exact drain"
    );
}

/// Harness: boost conservation. After at most PROOF_ENTRIES enqueues at
/// symbolic levels, the hierarchical boost (ticket CEP-94) is total: it
/// returns without a refusal class, the runnable count is unchanged, every
/// thread sits in the shallowest capacity chunk of the concatenation (level
/// zero holds min(population, CAPACITY_PER_LEVEL) threads), and the full
/// drain returns exactly the enqueued multiset once each: the boost neither
/// loses, duplicates, nor forges a thread identifier.
///
/// Model bound: 3 threads (always within the level-zero capacity, so the
/// chunk distribution lands them all in level zero), full 1024-slot
/// backing, symbolic levels and identifiers.
// CEP:ID: CS-b19
// CEP:WHAT: Proves the total hierarchical boost preserves the multiset of thread identifiers exactly, keeps the counters, and empties every level above zero for a within-capacity population.
// CEP:WHY: Discharges the conservation premise of the documented starvation bound (design.md 3.4 fair scheduling; CIV-REQ-004); the totality is the ticket CEP-94 property (no BoostOverflow refusal exists anymore).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); populations above CAPACITY_PER_LEVEL (the distribution into deeper chunks) are covered by the unit test test_boost_preserves_multiset_and_order.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched; RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (equation size of the fixed 16x64 geometry exceeds the solver budget; property NOT established by that run and not claimed; registry CS-b19; log verification/evidence/kani/proof_boost_conserves_multiset.log); rerun on a larger runner to discharge; not rerun in this review environment.
#[kani::proof]
#[kani::unwind(24)]
fn proof_boost_conserves_multiset() {
    let mut backing = [0; PROOF_SLOTS];
    let mut membership = [0; MEMBERSHIP_BACKING_LEN];
    let mut queue = RunQueue::from_zeroed(&mut backing, &mut membership).unwrap();
    let mut ids = [0; PROOF_ENTRIES];
    let mut entries = 0usize;

    let mut step = 0;
    while step < PROOF_ENTRIES {
        let level: u8 = kani::any();
        let tid: u64 = kani::any();
        if queue.enqueue(level, tid).is_ok() {
            ids[entries] = tid;
            entries += 1;
        }
        step += 1;
    }
    let before = queue.runnable_count();

    queue.boost_all();
    assert_eq!(
        queue.runnable_count(),
        before,
        "the total hierarchical boost must keep the runnable count"
    );
    let mut level = 1;
    while level < PRIORITY_LEVELS {
        assert_eq!(
            queue.level_len(level as u8),
            Ok(0),
            "a level above zero still holds threads after the boost"
        );
        level += 1;
    }
    assert_eq!(
        queue.runnable_count(),
        before,
        "boost changed the runnable population"
    );
    assert_eq!(
        queue.level_len(0).map(usize::from).ok(),
        Some(entries),
        "level zero does not hold exactly the boosted population"
    );

    while entries > 0 {
        let popped = match queue.dequeue() {
            Some(tid) => tid,
            None => panic!("queue drained before the boosted multiset was returned"),
        };
        let position = shadow_position(&ids[..entries], popped);
        assert!(
            position < entries,
            "boost duplicated or forged a thread identifier"
        );
        ids[position] = ids[entries - 1];
        entries -= 1;
    }
    assert!(
        queue.dequeue().is_none(),
        "queue holds threads beyond the boosted multiset"
    );
}

/// Harness: ring arithmetic. After bounded symbolic enqueue/dequeue
/// operations, every reachable state satisfies the capacity invariant
/// (each level length at most CAPACITY_PER_LEVEL, each head inside the
/// level's region, the runnable counter equal to the per-level sum).
/// Corrupting one level's head and length to arbitrary u16 values cannot
/// panic any ring operation or escape the level's owned slot region.
///
/// Model bound: 2 enqueues and 1 dequeue over symbolic level and
/// identifiers; one corrupted level with arbitrary u16 head and length.
// CEP:ID: CS-b20
// CEP:WHAT: Proves the ring capacity invariants over reachable states and panic freedom plus region confinement over corrupted metadata.
// CEP:WHY: Discharges the no-panic and bounds obligations for design.md 3.4 bounded state (CIV-REQ-004/005) including the corrupted-metadata adversary.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); ring_push's capacity precondition is exercised only within capacity on the reachable path and only for region confinement on the corrupted path.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched; RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (equation size of the fixed 16x64 geometry exceeds the solver budget; property NOT established by that run and not claimed; registry CS-b20; log verification/evidence/kani/proof_ring_arithmetic_capacity_invariants.log); rerun on a larger runner to discharge; not rerun in this review environment.
#[kani::proof]
#[kani::unwind(24)]
fn proof_ring_arithmetic_capacity_invariants() {
    let mut backing = [0; PROOF_SLOTS];
    let mut membership = [0; MEMBERSHIP_BACKING_LEN];
    let mut queue = RunQueue::from_zeroed(&mut backing, &mut membership).unwrap();

    let level: u8 = kani::any();
    let tid: u64 = kani::any();
    let second: u64 = kani::any();
    let _ = queue.enqueue(level, tid);
    let _ = queue.dequeue();
    let _ = queue.enqueue(level, second);

    let mut total = 0usize;
    let mut index = 0;
    while index < PRIORITY_LEVELS {
        let len = usize::from(queue.lens[index]);
        assert!(
            len <= CAPACITY_PER_LEVEL,
            "level occupancy exceeds the ring capacity"
        );
        assert!(
            usize::from(queue.heads[index]) < CAPACITY_PER_LEVEL,
            "ring head escaped the level region"
        );
        total += len;
        index += 1;
    }
    assert_eq!(
        total,
        usize::from(queue.runnable_count()),
        "runnable accounting drifted from the per-level counts"
    );

    let target: usize = kani::any();
    kani::assume(target < PRIORITY_LEVELS);
    let corrupt_head: u16 = kani::any();
    let corrupt_len: u16 = kani::any();
    queue.heads[target] = corrupt_head;
    queue.lens[target] = corrupt_len;
    let _ = queue.ring_pop(target);
    let _ = queue.ring_push(target, tid);
    let _ = queue.level_len(target as u8);
    let _ = queue.runnable_count();
    assert!(
        usize::from(queue.heads[target]) < CAPACITY_PER_LEVEL,
        "head not reduced into the level region after a pop"
    );
}

/// Harness: on_tick totality and exactness. Over the complete u8 level range
/// and the complete u16 consumed range, the decision is exactly Keep iff the
/// level is in range and the consumed slice is below QUANTUM; every other
/// input (invalid level, exhausted slice) fails closed to PreemptToNext, and
/// no input panics.
///
/// Model bound: none beyond the argument types; the input domain is
/// exhaustive (every u8 x u16 pair, symbolically).
// CEP:ID: CS-b21
// CEP:WHAT: Proves on_tick is the exact specified total function over all (u8, u16) pairs with the fail-closed arm.
// CEP:WHY: Discharges the design.md 3.4 preemption policy exactly, including the quantum boundary and the untrusted-level fail-closed arm (CIV-REQ-004).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); this harness has no loop bound beyond the unwind annotation.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sched; VERIFIED in the recorded central run 2026-12-01 (0 of 4 failed; registry CS-b21; log verification/evidence/kani/proof_on_tick_total_and_exact.log); not rerun in this review environment.
#[kani::proof]
#[kani::unwind(8)]
fn proof_on_tick_total_and_exact() {
    let level: u8 = kani::any();
    let consumed: u16 = kani::any();
    let decision = on_tick(level, consumed);
    let keep = usize::from(level) < PRIORITY_LEVELS && consumed < QUANTUM;
    if keep {
        assert!(
            matches!(decision, Decision::Keep),
            "a live level with an unexhausted slice must keep running"
        );
    } else {
        assert!(
            matches!(decision, Decision::PreemptToNext),
            "an invalid level or an exhausted slice must preempt"
        );
    }
}
