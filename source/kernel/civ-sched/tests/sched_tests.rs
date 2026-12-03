// CEP:FILE: source/kernel/civ-sched/tests/sched_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the scheduler queue model: construction and empty-queue behavior with the error taxonomy, level bounds, capacity exhaustion exactness, duplicate rejection, strict-priority drain, within-level FIFO, demotion membership, boost conservation and overflow, quantum boundary decisions, steal exactness with transactionality and watermark invariants, and the membership-map matrix (ticket CEP-93).
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.4 makes priority dominance, bounded starvation, and fail-closed queue operations the properties that must be pinned before the dispatcher trusts the model.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked backings and snapshots, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-sched output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model adversarial callers: out-of-range levels, duplicate identifiers, saturated rings, oversized boost populations, invalid backing stores.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-sched RunQueue, on_tick decision surface, SchedError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change plus the 12-scenario membership matrix CS-c116; Kani bounded proofs per proofs.rs (6 harnesses including CS-b54)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the drain and boost scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sched output recorded in verification/evidence/test-run.log

//! Adversarial tests for the scheduler queue model.

use civ_sched::{
    on_tick, Decision, RunQueue, SchedError, CAPACITY_PER_LEVEL, PRIORITY_LEVELS, QUANTUM,
};

const LEVEL_TOP: u8 = 0;
const LEVEL_ONE: u8 = 1;
const LEVEL_TWO: u8 = 2;
const LEVEL_MID: u8 = 3;
const LEVEL_BOTTOM: u8 = PRIORITY_LEVELS as u8 - 1;
const LEVEL_BEYOND: u8 = PRIORITY_LEVELS as u8;
const LEVEL_FAR: u8 = 255;
const TID_A: u64 = 7;
const TID_B: u64 = 9;
const TID_C: u64 = 11;
const TID_D: u64 = 13;
const TID_E: u64 = 17;
const TID_F: u64 = 19;
const TID_G: u64 = 23;
const TID_BASE: u64 = 100;
const BACKING_SLOTS: usize = PRIORITY_LEVELS * CAPACITY_PER_LEVEL;
const MEMBERSHIP_BACKING_LEN: usize = civ_sched::MEMBERSHIP_BACKING_LEN;
const SMALL_BACKING: usize = 1;
const BELOW_QUANTUM: u16 = QUANTUM - 1;
const AT_QUANTUM: u16 = QUANTUM;
const OVER_QUANTUM: u16 = QUANTUM + 1;
const POP_TWO: u16 = 2;
const POP_THREE: u16 = 3;
const POP_FOUR: u16 = 4;
const POP_FIVE: u16 = 5;
/// One thread (the overflow-chunk population).
const POP_ONE: u16 = 1;

/// Builds a fresh queue over a leaked backing store of the required size.
// CEP:WHAT: Builds a fresh run queue over a leaked backing store.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned queue memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(BACKING_SLOTS) construction pass per call; test-side only.
// CEP:EVIDENCE: cargo test -p civ-sched suite build; results recorded in verification/evidence/test-run.log.
fn build() -> RunQueue<'static> {
    let backing: &'static mut [u64] = Box::leak(vec![0; BACKING_SLOTS].into_boxed_slice());
    let membership: &'static mut [u64] =
        Box::leak(vec![0; MEMBERSHIP_BACKING_LEN].into_boxed_slice());
    RunQueue::new(backing, membership).expect("test configuration must be structurally valid")
}

/// Owned snapshot tuple: (runnable, watermark, heads, lens, slots, bitmap,
/// tids, levels).
type Snapshot = (
    u16,
    u16,
    [u16; PRIORITY_LEVELS],
    [u16; PRIORITY_LEVELS],
    Vec<u64>,
    Vec<u64>,
    Vec<u64>,
    Vec<u64>,
);

/// Owned snapshot of the complete queue state for transactionality asserts.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the queue is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(BACKING_SLOTS) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-sched transactionality assertions across the matrix.
fn snapshot(queue: &RunQueue<'_>) -> Snapshot {
    let (runnable, watermark, heads, lens, slots, bitmap, tids, levels) = queue.state();
    (
        runnable,
        watermark,
        heads,
        lens,
        slots.to_vec(),
        bitmap.to_vec(),
        tids.to_vec(),
        levels.to_vec(),
    )
}

#[test]
// CEP:ID: CS-c42
// CEP:WHAT: Rejects structurally invalid backing stores, pins the empty-queue contract (dequeue and steal return None, can_steal is false, counters are zero), and pins the SchedError taxonomy's display strings.
// CEP:WHY: Fail-closed construction and the idle-handoff contract (empty queue means the caller runs its idle thread) are the properties every dispatcher depends on first; the display strings keep the fixed diagnostics from drifting (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-sched test_fresh_queue_empty_and_backing_validated.
fn test_fresh_queue_empty_and_backing_validated() {
    let mut empty: [u64; 0] = [];
    let mut empty_membership = vec![0; MEMBERSHIP_BACKING_LEN];
    assert_eq!(
        RunQueue::new(&mut empty, &mut empty_membership).unwrap_err(),
        SchedError::InvalidArgument
    );
    let mut empty_backing = vec![0; BACKING_SLOTS];
    let mut empty_membership_too: [u64; 0] = [];
    assert_eq!(
        RunQueue::new(&mut empty_backing, &mut empty_membership_too).unwrap_err(),
        SchedError::InvalidArgument
    );
    let mut small = vec![0; SMALL_BACKING];
    let mut small_membership = vec![0; MEMBERSHIP_BACKING_LEN];
    assert_eq!(
        RunQueue::new(&mut small, &mut small_membership).unwrap_err(),
        SchedError::InvalidArgument
    );
    let mut large = vec![0; BACKING_SLOTS + SMALL_BACKING];
    let mut large_membership = vec![0; MEMBERSHIP_BACKING_LEN];
    assert_eq!(
        RunQueue::new(&mut large, &mut large_membership).unwrap_err(),
        SchedError::InvalidArgument
    );
    let mut right_backing = vec![0; BACKING_SLOTS];
    let mut membership_oversized = vec![0; MEMBERSHIP_BACKING_LEN + SMALL_BACKING];
    assert_eq!(
        RunQueue::new(&mut right_backing, &mut membership_oversized).unwrap_err(),
        SchedError::InvalidArgument
    );
    let mut membership_undersized = vec![0; MEMBERSHIP_BACKING_LEN - SMALL_BACKING];
    assert_eq!(
        RunQueue::new(&mut right_backing, &mut membership_undersized).unwrap_err(),
        SchedError::InvalidArgument
    );

    let mut queue = build();
    assert_eq!(queue.dequeue(), None);
    assert_eq!(queue.steal_highest(), None);
    assert!(!queue.can_steal());
    assert_eq!(queue.runnable_count(), 0);
    assert_eq!(queue.watermark(), 0);
    assert_eq!(queue.level_len(LEVEL_TOP), Ok(0));

    assert_eq!(
        SchedError::InvalidArgument.to_string(),
        "invalid backing store size for run queue"
    );
    assert_eq!(
        SchedError::LevelOutOfRange.to_string(),
        "priority level index outside the configured levels"
    );
    assert_eq!(
        SchedError::LevelFull.to_string(),
        "priority level ring has no free slot"
    );
    assert_eq!(
        SchedError::DuplicateThread.to_string(),
        "thread id is already queued"
    );
    assert_eq!(SchedError::NotQueued.to_string(), "thread id is not queued");
}

#[test]
// CEP:ID: CS-c43
// CEP:WHAT: Rejects out-of-range levels on enqueue and level_len, leaves the queue byte-identical after every rejection, and keeps the queue usable afterwards.
// CEP:WHY: Untrusted level indices are the first adversarial input of the dispatch path; the fail-closed classification and the transactionality guarantee (crate invariant 7) must hold together.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; one seeded thread.
// CEP:COST: offline test execution; one full snapshot comparison.
// CEP:EVIDENCE: cargo test -p civ-sched test_level_bounds_rejected_transactionally.
fn test_level_bounds_rejected_transactionally() {
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed enqueue");
    let before = snapshot(&queue);
    assert_eq!(
        queue.enqueue(LEVEL_BEYOND, TID_B).unwrap_err(),
        SchedError::LevelOutOfRange
    );
    assert_eq!(
        queue.enqueue(LEVEL_FAR, TID_C).unwrap_err(),
        SchedError::LevelOutOfRange
    );
    assert_eq!(
        queue.level_len(LEVEL_BEYOND).unwrap_err(),
        SchedError::LevelOutOfRange
    );
    assert_eq!(snapshot(&queue), before);
    assert_eq!(queue.dequeue(), Some(TID_A));
    assert_eq!(queue.dequeue(), None);
}

#[test]
// CEP:ID: CS-c44
// CEP:WHAT: Fills one level ring to CAPACITY_PER_LEVEL and asserts the next enqueue fails exactly there with LevelFull, byte-identically, while the queue stays drainable in FIFO order.
// CEP:WHY: Capacity exhaustion must be exact (the 64th thread is accepted, the 65th rejected) because the boost overflow bound and the per-CPU sizing both rely on the exact capacity edge.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; identifiers distinct from the filler range.
// CEP:COST: offline test execution; one full snapshot comparison.
// CEP:EVIDENCE: cargo test -p civ-sched test_capacity_exhaustion_is_exact.
fn test_capacity_exhaustion_is_exact() {
    let mut queue = build();
    let mut tid = TID_BASE;
    let mut inserted = 0;
    while inserted < CAPACITY_PER_LEVEL {
        queue.enqueue(LEVEL_ONE, tid).expect("fill within capacity");
        tid += 1;
        inserted += 1;
    }
    assert_eq!(queue.level_len(LEVEL_ONE), Ok(CAPACITY_PER_LEVEL as u16));
    let before = snapshot(&queue);
    assert_eq!(
        queue.enqueue(LEVEL_ONE, TID_A).unwrap_err(),
        SchedError::LevelFull
    );
    assert_eq!(snapshot(&queue), before);
    assert_eq!(queue.dequeue(), Some(TID_BASE));
    queue
        .enqueue(LEVEL_ONE, TID_A)
        .expect("freed slot is reusable");
    assert_eq!(queue.level_len(LEVEL_ONE), Ok(CAPACITY_PER_LEVEL as u16));
    assert_eq!(queue.dequeue(), Some(TID_BASE + 1));
}

#[test]
// CEP:ID: CS-c45
// CEP:WHAT: Refuses a duplicate enqueue both across levels and within the same level, byte-identically, while a distinct thread is still accepted.
// CEP:WHY: The uniqueness invariant (crate invariant 3) is what makes dequeue lossless; a duplicate identifier in two levels would be dequeued twice and scheduled twice.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; one seeded thread.
// CEP:COST: offline test execution; one full snapshot comparison.
// CEP:EVIDENCE: cargo test -p civ-sched test_duplicate_enqueue_refused.
fn test_duplicate_enqueue_refused() {
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed enqueue");
    let before = snapshot(&queue);
    assert_eq!(
        queue.enqueue(LEVEL_ONE, TID_A).unwrap_err(),
        SchedError::DuplicateThread
    );
    assert_eq!(
        queue.enqueue(LEVEL_TOP, TID_A).unwrap_err(),
        SchedError::DuplicateThread
    );
    assert_eq!(snapshot(&queue), before);
    queue
        .enqueue(LEVEL_TOP, TID_B)
        .expect("distinct thread still accepted");
    assert_eq!(usize::from(queue.runnable_count()), 1 + 1);
    assert_eq!(queue.dequeue(), Some(TID_A));
    assert_eq!(queue.dequeue(), Some(TID_B));
}

#[test]
// CEP:ID: CS-c46
// CEP:WHAT: Drains a queue seeded across mixed levels in strict priority order: every level-zero thread first (FIFO), then level one, then level two, then level three, then None.
// CEP:WHY: Priority dominance (crate invariant 4) is the dispatch contract; a mixed-level seed with interleaved enqueues pins the exact drain sequence a CPU would observe.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-sched test_drain_is_strict_priority_order; Kani harness proof_priority_dominance.
fn test_drain_is_strict_priority_order() {
    let mut queue = build();
    queue.enqueue(LEVEL_TWO, TID_A).expect("seed level two");
    queue.enqueue(LEVEL_TOP, TID_B).expect("seed level zero");
    queue.enqueue(LEVEL_ONE, TID_C).expect("seed level one");
    queue.enqueue(LEVEL_TWO, TID_D).expect("append level two");
    queue.enqueue(LEVEL_MID, TID_E).expect("seed level three");
    queue.enqueue(LEVEL_TOP, TID_F).expect("append level zero");
    let expected = [TID_B, TID_F, TID_C, TID_A, TID_D, TID_E];
    for tid in expected {
        assert_eq!(queue.dequeue(), Some(tid));
    }
    assert_eq!(queue.dequeue(), None);
    assert!(!queue.can_steal());
}

#[test]
// CEP:ID: CS-c47
// CEP:WHAT: Enqueues six threads at one level and asserts the drain returns exactly the enqueue order, then None.
// CEP:WHY: FIFO within a level (crate invariant 5) is the latency contract of the level; reordering inside a level would break every reasoning about the queue, including the starvation bound's ahead-set argument.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-sched test_fifo_within_level_exact.
fn test_fifo_within_level_exact() {
    let mut queue = build();
    let order = [TID_A, TID_B, TID_C, TID_D, TID_E, TID_F];
    for tid in order {
        queue.enqueue(LEVEL_MID, tid).expect("mid-level fill");
    }
    for tid in order {
        assert_eq!(queue.dequeue(), Some(tid));
    }
    assert_eq!(queue.dequeue(), None);
}

#[test]
// CEP:ID: CS-c48
// CEP:WHAT: Demotes a middle thread to the next level's tail while the source level's remaining threads keep their FIFO order; a missing thread fails closed with NotQueued; a bottom-level thread stays at the bottom tail; a full destination rejects with LevelFull before any mutation.
// CEP:WHY: design.md 3.4 multilevel feedback: demotion is the mechanism that sinks CPU-bound threads, and it must not disturb the threads left behind (crate invariant 5).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; two full snapshot comparisons.
// CEP:EVIDENCE: cargo test -p civ-sched test_demotion_preserves_membership.
fn test_demotion_preserves_membership() {
    let mut queue = build();
    queue.enqueue(LEVEL_TWO, TID_A).expect("seed level two");
    queue.enqueue(LEVEL_TWO, TID_B).expect("seed level two");
    queue.enqueue(LEVEL_TWO, TID_C).expect("seed level two");
    let before = snapshot(&queue);
    assert_eq!(queue.demote(TID_D).unwrap_err(), SchedError::NotQueued);
    assert_eq!(snapshot(&queue), before);
    queue.demote(TID_B).expect("demote middle thread");
    assert_eq!(queue.level_len(LEVEL_TWO), Ok(POP_TWO));
    assert_eq!(queue.level_len(LEVEL_MID), Ok(1));
    assert_eq!(queue.runnable_count(), POP_THREE);
    assert_eq!(queue.dequeue(), Some(TID_A));
    assert_eq!(queue.dequeue(), Some(TID_C));
    assert_eq!(queue.dequeue(), Some(TID_B));
    assert_eq!(queue.dequeue(), None);

    let mut bottom = build();
    bottom.enqueue(LEVEL_BOTTOM, TID_A).expect("seed bottom");
    bottom.enqueue(LEVEL_BOTTOM, TID_B).expect("seed bottom");
    bottom.demote(TID_A).expect("bottom demotion stays");
    assert_eq!(bottom.level_len(LEVEL_BOTTOM), Ok(POP_TWO));
    assert_eq!(bottom.dequeue(), Some(TID_B));
    assert_eq!(bottom.dequeue(), Some(TID_A));

    let mut full = build();
    let mut tid = TID_BASE;
    let mut inserted = 0;
    while inserted < CAPACITY_PER_LEVEL {
        full.enqueue(LEVEL_MID, tid)
            .expect("fill destination level");
        tid += 1;
        inserted += 1;
    }
    full.enqueue(LEVEL_TWO, TID_G).expect("seed source level");
    let before_full = snapshot(&full);
    assert_eq!(full.demote(TID_G).unwrap_err(), SchedError::LevelFull);
    assert_eq!(snapshot(&full), before_full);
}

#[test]
// CEP:ID: CS-c49
// CEP:WHAT: Boosts a queue seeded across levels and asserts the hierarchical distribution: the boost concatenation (level 0's FIFO, then level 1's, and so on) is re-chunked into CAPACITY_PER_LEVEL-sized chunks from level 0 down, counters unchanged, the multiset conserved; a population above the level-zero capacity lands its overflow chunks in the deeper levels instead of failing closed (ticket CEP-94), including the boundary case of exactly one level-full population and a thread seeded past it.
// CEP:WHY: The boost is the anti-starvation mechanism behind the documented bound W = BOOST_INTERVAL + (population - 1) * QUANTUM, unconditional under the hierarchical distribution; conservation (multiset and per-level FIFO) is the premise registered to Kani harness proof_boost_conserves_multiset (RUN RESOURCE-LIMITED in the recorded central run; the property is not established there), pinned here with known populations below, at, and above the level-zero capacity.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; snapshot comparisons on the below-capacity and distribution paths.
// CEP:EVIDENCE: cargo test -p civ-sched test_boost_preserves_multiset_and_order; Kani harness proof_boost_conserves_multiset.
fn test_boost_preserves_multiset_and_order() {
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed level zero");
    queue.enqueue(LEVEL_TOP, TID_B).expect("seed level zero");
    queue.enqueue(LEVEL_ONE, TID_C).expect("seed level one");
    queue.enqueue(LEVEL_TWO, TID_D).expect("seed level two");
    queue.enqueue(LEVEL_TWO, TID_E).expect("seed level two");
    let before = snapshot(&queue);
    queue.boost_all();
    assert_eq!(queue.level_len(LEVEL_TOP), Ok(POP_FIVE));
    for level in 1..PRIORITY_LEVELS {
        assert_eq!(queue.level_len(level as u8), Ok(0));
    }
    let after = snapshot(&queue);
    assert_eq!(after.0, before.0);
    assert_eq!(after.1, before.1);
    let expected = [TID_A, TID_B, TID_C, TID_D, TID_E];
    for tid in expected {
        assert_eq!(queue.dequeue(), Some(tid));
    }
    assert_eq!(queue.dequeue(), None);

    // The hierarchical distribution (ticket CEP-94): a population past the
    // level-zero capacity fills level zero exactly, then lands the overflow
    // chunks in the deeper levels, in concatenation order, conserving the
    // multiset and the counters.
    let mut crowded = build();
    let mut tid = TID_BASE;
    let mut inserted = 0;
    while inserted < CAPACITY_PER_LEVEL {
        crowded.enqueue(LEVEL_TOP, tid).expect("fill level zero");
        tid += 1;
        inserted += 1;
    }
    crowded
        .enqueue(LEVEL_ONE, TID_G)
        .expect("seed one thread past the level-zero capacity");
    let before_crowded = snapshot(&crowded);
    crowded.boost_all();
    assert_eq!(
        crowded.level_len(LEVEL_TOP),
        Ok(CAPACITY_PER_LEVEL as u16),
        "level zero fills to exactly its capacity"
    );
    assert_eq!(
        crowded.level_len(LEVEL_ONE),
        Ok(POP_ONE),
        "the overflow chunk lands in level one"
    );
    for level in 2..PRIORITY_LEVELS {
        assert_eq!(crowded.level_len(level as u8), Ok(0));
    }
    let after_crowded = snapshot(&crowded);
    assert_eq!(after_crowded.0, before_crowded.0);
    assert_eq!(after_crowded.1, before_crowded.1);
    // Strict priority drains level 0's chunk before the overflow chunk.
    assert_eq!(crowded.dequeue(), Some(TID_BASE));
    assert_eq!(crowded.level_len(LEVEL_ONE), Ok(POP_ONE));
    let mut follower = TID_BASE + 1;
    while follower < TID_BASE + CAPACITY_PER_LEVEL as u64 {
        assert_eq!(crowded.dequeue(), Some(follower));
        follower += 1;
    }
    assert_eq!(crowded.level_len(LEVEL_ONE), Ok(POP_ONE));
    assert_eq!(crowded.dequeue(), Some(TID_G));
    assert_eq!(crowded.level_len(LEVEL_ONE), Ok(0));
    assert_eq!(crowded.dequeue(), None);
}

#[test]
// CEP:ID: CS-c50
// CEP:WHAT: Pins the quantum boundary: every consumed value below QUANTUM keeps the slice, the value at QUANTUM preempts (and every value above), and an out-of-range level preempts at any consumed value (fail closed); the decision is stable under replay.
// CEP:WHY: design.md 3.4 preemption: the boundary is exactly QUANTUM, and the fail-closed arm is the security property that an unvalidated level can never extend a slice (crate docs, on_tick contract).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; QUANTUM iterations over the boundary sweep.
// CEP:EVIDENCE: cargo test -p civ-sched test_quantum_boundary_decisions; Kani harness proof_on_tick_total_and_exact.
fn test_quantum_boundary_decisions() {
    assert_eq!(on_tick(LEVEL_TOP, 0), Decision::Keep);
    assert_eq!(on_tick(LEVEL_TOP, BELOW_QUANTUM), Decision::Keep);
    assert_eq!(on_tick(LEVEL_TOP, AT_QUANTUM), Decision::PreemptToNext);
    assert_eq!(on_tick(LEVEL_TOP, OVER_QUANTUM), Decision::PreemptToNext);
    assert_eq!(on_tick(LEVEL_BOTTOM, BELOW_QUANTUM), Decision::Keep);
    assert_eq!(on_tick(LEVEL_BEYOND, 0), Decision::PreemptToNext);
    assert_eq!(
        on_tick(LEVEL_BEYOND, BELOW_QUANTUM),
        Decision::PreemptToNext
    );
    assert_eq!(on_tick(LEVEL_FAR, AT_QUANTUM), Decision::PreemptToNext);
    assert_eq!(
        on_tick(LEVEL_ONE, BELOW_QUANTUM),
        on_tick(LEVEL_ONE, BELOW_QUANTUM)
    );

    let mut consumed: u16 = 0;
    while consumed < AT_QUANTUM {
        assert_eq!(on_tick(LEVEL_ONE, consumed), Decision::Keep);
        consumed += 1;
    }
    assert_eq!(on_tick(LEVEL_ONE, consumed), Decision::PreemptToNext);
}

#[test]
// CEP:ID: CS-c51
// CEP:WHAT: Steals exactly one thread (the highest-priority head) leaving the rest FIFO-preserved and the queue reporting the reduced population; every failing operation across the matrix leaves the queue byte-identical; the watermark is the maximum observed population and never decreases.
// CEP:WHY: design.md 3.4 work stealing must remove exactly one entry per call (a balancer that drained a queue in one operation would starve the source CPU), and transactionality plus the watermark high-water mark are the accounting guarantees the sizing logic depends on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; three full snapshot comparisons.
// CEP:EVIDENCE: cargo test -p civ-sched test_steal_exactness_transactionality_watermark.
fn test_steal_exactness_transactionality_watermark() {
    let mut queue = build();
    queue.enqueue(LEVEL_ONE, TID_A).expect("seed level one");
    queue.enqueue(LEVEL_ONE, TID_B).expect("seed level one");
    queue.enqueue(LEVEL_ONE, TID_C).expect("seed level one");
    assert!(queue.can_steal());
    let before = snapshot(&queue);
    assert_eq!(queue.steal_highest(), Some(TID_A));
    assert_eq!(queue.runnable_count(), POP_TWO);
    assert_eq!(usize::from(before.0), 1 + POP_TWO as usize);
    assert_eq!(queue.dequeue(), Some(TID_B));
    assert_eq!(queue.dequeue(), Some(TID_C));
    assert_eq!(queue.dequeue(), None);
    assert!(!queue.can_steal());
    assert_eq!(queue.steal_highest(), None);

    let mut guard = build();
    guard.enqueue(LEVEL_TOP, TID_A).expect("seed guard queue");
    guard.enqueue(LEVEL_ONE, TID_B).expect("seed guard queue");
    let before_guard = snapshot(&guard);
    assert!(guard.enqueue(LEVEL_BEYOND, TID_C).is_err());
    assert!(guard.enqueue(LEVEL_TOP, TID_A).is_err());
    assert!(guard.demote(TID_C).is_err());
    assert!(guard.level_len(LEVEL_FAR).is_err());
    assert_eq!(snapshot(&guard), before_guard);

    let mut full = build();
    let mut tid = TID_BASE;
    let mut inserted = 0;
    while inserted < CAPACITY_PER_LEVEL {
        full.enqueue(LEVEL_MID, tid).expect("fill mid level");
        tid += 1;
        inserted += 1;
    }
    let before_full = snapshot(&full);
    assert!(full.enqueue(LEVEL_MID, TID_A).is_err());
    assert_eq!(snapshot(&full), before_full);

    let mut marks = build();
    marks.enqueue(LEVEL_TOP, TID_A).expect("seed watermark");
    marks.enqueue(LEVEL_TOP, TID_B).expect("seed watermark");
    marks.enqueue(LEVEL_TOP, TID_C).expect("seed watermark");
    assert_eq!(marks.watermark(), POP_THREE);
    marks.dequeue().expect("drain one thread");
    assert_eq!(marks.watermark(), POP_THREE);
    marks.enqueue(LEVEL_TOP, TID_D).expect("refill to three");
    assert_eq!(marks.watermark(), POP_THREE);
    marks.enqueue(LEVEL_TOP, TID_E).expect("push to four");
    assert_eq!(marks.watermark(), POP_FOUR);
}

#[test]
// CEP:ID: CS-c116
// CEP:WHAT: Exercises the membership-map matrix (ticket CEP-93): duplicate refusal across levels and after dequeue/re-enqueue cycles, identifier 0 (the sentinel-killer) as a full lifecycle member, demotion of an absent identifier and of a member whose level word must track the moves, boost level-word updates leaving every member demotable, the fill-drain-refill family proving complete map removal, re-enqueue uniqueness after demotion, the transactional map byte-identity of the DuplicateThread and NotQueued rejections, drain order preservation under interleaved map-maintaining operations, the accounting consistency of the runnable counter and watermark across map operations, adversarial identifier patterns (u64::MAX, powers of two, a dense sequential family), the demotion LevelFull refusal leaving the map untouched, and the demote-to-bottom round-robin re-entry.
// CEP:WHY: The tid-keyed map (ticket CEP-93) replaced the full-queue uniqueness scan on the enqueue hot path and the full-queue demotion locate; a map/ring divergence would refuse legal enqueues or admit duplicates (breaking the lossless dequeue contract), and a stale level word would demote from the wrong ring, so every observable surface of the map — membership, level words, removal completeness, transactional preservation on every rejection — is pinned before the kernel trusts the new bound (standards 61.1, 61.4, 66.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 1024-slot ring backing and the 4128-word membership backing; the documented LIFO free-list discipline does not apply here (rings, not free lists).
// CEP:COST: O(scenarios * population) queue operations; offline test execution.
// CEP:EVIDENCE: cargo test -p civ-sched test_membership_map_matrix; results recorded in verification/evidence/test-run.log; Kani consistency harness CS-b54 in src/proofs.rs.
fn test_membership_map_matrix() {
    // Scenario 1: duplicate refusal across levels and across a
    // dequeue/re-enqueue cycle.
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed");
    assert_eq!(
        queue.enqueue(LEVEL_ONE, TID_A),
        Err(SchedError::DuplicateThread)
    );
    let drained = queue.dequeue().expect("drain the seed");
    assert_eq!(drained, TID_A);
    queue
        .enqueue(LEVEL_TWO, TID_A)
        .expect("re-enqueue after dequeue must clear the map entry");
    assert_eq!(
        queue.enqueue(LEVEL_TOP, TID_A),
        Err(SchedError::DuplicateThread)
    );

    // Scenario 2: identifier 0 is a legal member (occupancy is a bitmap bit,
    // not a sentinel value).
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, 0).expect("identifier 0 enqueues");
    assert_eq!(
        queue.enqueue(LEVEL_ONE, 0),
        Err(SchedError::DuplicateThread)
    );
    assert_eq!(queue.dequeue(), Some(0), "identifier 0 drains");
    queue
        .enqueue(LEVEL_ONE, 0)
        .expect("identifier 0 re-enqueues after drain");

    // Scenario 3: demote of an absent identifier is NotQueued and
    // transactional over the whole map.
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed");
    let before = snapshot(&queue);
    assert_eq!(queue.demote(TID_B), Err(SchedError::NotQueued));
    assert_eq!(
        before,
        snapshot(&queue),
        "the NotQueued rejection must be byte-identical"
    );

    // Scenario 4: demotion moves the member and its level word tracks the
    // moves: a member stays demotable down to the bottom and round-robins
    // there.
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed");
    queue.demote(TID_A).expect("first demotion");
    assert_eq!(
        queue.enqueue(LEVEL_TOP, TID_A),
        Err(SchedError::DuplicateThread),
        "the moved member is still unique"
    );
    queue.demote(TID_A).expect("second demotion");
    queue.demote(TID_A).expect("bottom demotion");
    queue.demote(TID_A).expect("bottom round-robin re-entry");

    // Scenario 5: boost updates every level word: after the boost each member
    // is still demotable exactly once per level.
    let mut queue = build();
    queue.enqueue(LEVEL_TWO, TID_A).expect("seed level two");
    queue.enqueue(LEVEL_ONE, TID_B).expect("seed level one");
    queue.boost_all();
    assert_eq!(
        queue.enqueue(LEVEL_TWO, TID_A),
        Err(SchedError::DuplicateThread)
    );
    assert_eq!(
        queue.enqueue(LEVEL_TWO, TID_B),
        Err(SchedError::DuplicateThread)
    );
    queue.demote(TID_A).expect("boosted member demotable");
    queue.demote(TID_B).expect("boosted member demotable");

    // Scenario 6: fill, drain, and refill — map removal must be complete.
    let mut queue = build();
    for index in 0..8u64 {
        queue.enqueue(LEVEL_TOP, 0x5200 + index).expect("fill");
    }
    for index in 0..8u64 {
        let tid = queue.dequeue().expect("drain");
        assert_eq!(tid, 0x5200 + index, "FIFO order under the map");
    }
    for index in 0..8u64 {
        queue
            .enqueue(LEVEL_ONE, 0x5200 + index)
            .unwrap_or_else(|_| panic!("refill {index} must succeed after the full drain"));
    }

    // Scenario 7: the DuplicateThread rejection is transactional over the
    // whole map (bitmap, tids, and levels byte-identical).
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("seed");
    let before = snapshot(&queue);
    assert_eq!(
        queue.enqueue(LEVEL_ONE, TID_A),
        Err(SchedError::DuplicateThread)
    );
    assert_eq!(
        before,
        snapshot(&queue),
        "the duplicate rejection must be byte-identical"
    );

    // Scenario 8: drain order is preserved under interleaved
    // map-maintaining operations.
    let mut queue = build();
    queue.enqueue(LEVEL_TWO, TID_C).expect("c");
    queue.enqueue(LEVEL_TOP, TID_A).expect("a");
    queue.enqueue(LEVEL_ONE, TID_B).expect("b");
    queue.demote(TID_A).expect("interleaved demotion");
    assert_eq!(
        queue.dequeue(),
        Some(TID_B),
        "the earlier level-one member stays ahead of the demoted tail"
    );
    assert_eq!(
        queue.dequeue(),
        Some(TID_A),
        "the demoted member re-enters at its destination tail"
    );
    assert_eq!(queue.dequeue(), Some(TID_C), "level two last");

    // Scenario 9: the accounting counters stay consistent across map
    // operations (enqueue, demote, boost, dequeue).
    let mut queue = build();
    queue.enqueue(LEVEL_TOP, TID_A).expect("a");
    queue.enqueue(LEVEL_TOP, TID_B).expect("b");
    queue.demote(TID_A).expect("demote");
    queue.boost_all();
    // The boost moves the demoted member back to level 0 behind the member
    // that stayed there, so the drain order is B then A.
    assert_eq!(queue.dequeue(), Some(TID_B));
    assert_eq!(queue.dequeue(), Some(TID_A));
    assert_eq!(queue.dequeue(), None);
    assert_eq!(queue.runnable_count(), 0);
    assert_eq!(queue.watermark(), POP_TWO);

    // Scenario 10: adversarial identifier patterns (u64::MAX, powers of two,
    // and a dense sequential family) all behave as plain members.
    let mut queue = build();
    let tids = [
        u64::MAX,
        1 << 32,
        1 << 16,
        0x5300,
        0x5301,
        0x5302,
        0x5303,
        0x5304,
    ];
    for tid in tids {
        queue
            .enqueue(LEVEL_TOP, tid)
            .unwrap_or_else(|_| panic!("tid {tid} must enqueue"));
    }
    for tid in tids {
        assert_eq!(
            queue.enqueue(LEVEL_ONE, tid),
            Err(SchedError::DuplicateThread)
        );
    }
    for tid in tids {
        queue.demote(tid).expect("each adversarial member demotes");
    }

    // Scenario 11: a demotion into a full destination level is LevelFull and
    // leaves the map untouched (byte-identical, level word included).
    let mut queue = build();
    for index in 0..CAPACITY_PER_LEVEL {
        queue
            .enqueue(LEVEL_ONE, 0x5400 + index as u64)
            .expect("fill the destination level");
    }
    queue.enqueue(LEVEL_TOP, TID_A).expect("the victim member");
    let before = snapshot(&queue);
    assert_eq!(queue.demote(TID_A), Err(SchedError::LevelFull));
    assert_eq!(
        before,
        snapshot(&queue),
        "the LevelFull rejection must be byte-identical"
    );

    // Scenario 12: a bottom-level member round-robins (stays at the bottom
    // level's tail) without a map level change.
    let mut queue = build();
    queue.enqueue(LEVEL_BOTTOM, TID_A).expect("bottom seed");
    queue.enqueue(LEVEL_BOTTOM, TID_B).expect("bottom second");
    queue
        .demote(TID_A)
        .expect("bottom demotion re-enters at the tail");
    assert_eq!(
        queue.dequeue(),
        Some(TID_B),
        "the re-entered member is now behind"
    );
    assert_eq!(queue.dequeue(), Some(TID_A));
    let _ = LEVEL_BOTTOM;
}
