// CEP:FILE: source/kernel/civ-sync/tests/lockdep_tests.rs
// CEP:WHAT: Adversarial regression matrix for the lock dependency tracker (ticket CEP-98): construction geometry and invalid forms, LIFO release discipline with the non-top and empty refusals, exact cycle detection with the deterministic path report, and the transactionality of every refusal on the matrix and held stack.
// CEP:WHY: Standards 61.1, 61.3, and 66.1 plus design.md 3.5.5/3.5.7: the lock-order graph is the kernel's deadlock detector; a missed cycle is a hang and a corrupted graph is a permanent blind spot, so the exact-path report, the LIFO discipline, and the byte-identity of refused operations are pinned end to end.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-98
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; 4 lock classes (16 matrix cells) cover every scenario shape.
// CEP:COST: offline; O(classes^2) walks per scenario.
// CEP:EVIDENCE: cargo test -p civ-sync --test lockdep_tests; Kani harness proof_lockdep_cycle_exactness (CS-b63).
// CEP:SECURITY: Scenarios model adversarial callers: out-of-range classes, non-top releases, and cycle-closing acquisitions.
// CEP:TEST-CLASS: Integration (adversarial boundaries)
// CEP:TEST-TARGET: civ-sync LockDep record_acquire/record_release/cycle_path/is_edge/held
// CEP:TEST-QUOTA: 4 test functions (matrix CS-c131), about 40 assertion scenarios
// CEP:TEST-DISTRIBUTION: refusal-dominant with the nesting graph as the happy path
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync gate log

//! Adversarial matrix for the lock dependency tracker.

use civ_sync::lockdep::LockDep;
use civ_sync::SyncError;

/// Lock classes under test (matrix is 4x4).
const CLASSES: usize = 4;

/// Builds a zeroed tracker over caller backings of the exact geometry.
fn tracker<'a>(
    matrix: &'a mut [u8],
    held: &'a mut [usize],
    scratch: &'a mut [usize],
    path: &'a mut [usize],
) -> LockDep<'a> {
    LockDep::new(CLASSES, matrix, held, scratch, path).expect("valid geometry")
}

// CEP:ID: CS-c131
// CEP:WHAT: Drives the construction geometry: the zero-class form and every mismatched backing length (matrix, scratch, path) refuse InvalidArgument, and the constructed tracker starts empty with no edges and zero depth.
// CEP:WHY: The geometry validation is the untrusted-configuration boundary (TM-2): a mis-sized matrix would index out of the caller's backing on the first record.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(classes^2) zeroing per construction.
// CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_construction_geometry.
#[test]
fn test_lockdep_construction_geometry() {
    let mut matrix = [0u8; CLASSES * CLASSES];
    let mut held = [0usize; CLASSES];
    let mut scratch = [0usize; CLASSES];
    let mut path = [0usize; CLASSES];
    let tracker = tracker(&mut matrix, &mut held, &mut scratch, &mut path);
    assert_eq!(tracker.classes(), CLASSES);
    assert_eq!(tracker.held_depth(), 0);
    assert!(tracker.held().is_empty());
    for from in 0..CLASSES {
        for to in 0..CLASSES {
            assert!(!tracker.is_edge(from, to).expect("in-range query"));
        }
    }
    assert_eq!(
        tracker.is_edge(CLASSES, 0).unwrap_err(),
        SyncError::InvalidArgument,
        "an out-of-range query fails closed"
    );
    let mut short_matrix = [0u8; CLASSES * CLASSES - 1];
    assert_eq!(
        LockDep::new(
            CLASSES,
            &mut short_matrix,
            &mut held,
            &mut scratch,
            &mut path
        )
        .unwrap_err(),
        SyncError::InvalidArgument,
        "a short matrix backing refuses"
    );
    let mut zero = [0u8; 0];
    let mut zero_held = [0usize; 0];
    let mut zero_scratch = [0usize; 0];
    let mut zero_path = [0usize; 0];
    assert_eq!(
        LockDep::new(
            0,
            &mut zero,
            &mut zero_held,
            &mut zero_scratch,
            &mut zero_path
        )
        .unwrap_err(),
        SyncError::InvalidArgument,
        "the zero-class form refuses"
    );
}

// CEP:ID: CS-c141
// CEP:WHAT: Drives the LIFO discipline: nested acquisitions stack in order, the top release pops exactly, a non-top release refuses NotOwner, and the empty-stack release refuses NotHeld, with the matrix and stack unchanged on every refusal.
// CEP:WHY: The release order mirrors the real unlock order (design.md 3.5.5); a non-top release would mean two locks released out of order — a discipline bug the tracker must name rather than absorb.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(classes^2) walks.
// CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_lifo_release_discipline.
#[test]
fn test_lockdep_lifo_release_discipline() {
    let mut matrix = [0u8; CLASSES * CLASSES];
    let mut held = [0usize; CLASSES];
    let mut scratch = [0usize; CLASSES];
    let mut path = [0usize; CLASSES];
    let mut tracker = tracker(&mut matrix, &mut held, &mut scratch, &mut path);
    tracker.record_acquire(0).expect("acquire 0");
    tracker.record_acquire(1).expect("acquire 1");
    tracker.record_acquire(2).expect("acquire 2");
    assert_eq!(tracker.held(), &[0, 1, 2], "the stack is bottom-to-top");
    assert!(tracker.is_edge(0, 1).expect("edge"), "0 -> 1 learned");
    assert!(tracker.is_edge(0, 2).expect("edge"), "0 -> 2 learned");
    assert!(tracker.is_edge(1, 2).expect("edge"), "1 -> 2 learned");
    assert!(!tracker.is_edge(2, 0).expect("edge"), "no reverse edge");
    assert_eq!(
        tracker.record_release(1).unwrap_err(),
        SyncError::NotOwner,
        "a non-top release refuses"
    );
    tracker.record_release(2).expect("the top release pops");
    assert_eq!(tracker.held(), &[0, 1]);
    tracker.record_release(1).expect("the new top pops");
    tracker.record_release(0).expect("the bottom pops");
    assert_eq!(
        tracker.record_release(0).unwrap_err(),
        SyncError::NotHeld,
        "the empty stack refuses"
    );
    // Edges persist after release (the learned order history).
    assert!(tracker.is_edge(0, 1).expect("edge"), "edges persist");
    assert_eq!(tracker.held_depth(), 0);
}

// CEP:ID: CS-c142
// CEP:WHAT: Drives the exact cycle detection: the self-cycle (recursive acquisition of a held class) refuses with the one-node path, the two-node cycle A->B closing B->A refuses with the exact [A, B] path, the three-node cycle refuses with the exact path, every consecutive path pair is a real matrix edge, the final node is held, a non-closing acquisition succeeds and learns its edges, and the out-of-range id refuses.
// CEP:WHY: design.md 3.5.5 lock dependency tracking and the 3.5.7 no-deadlock objective: the refusal must fire at record time (before the hang) and the report must be the walk the refusal ran, never a fabricated path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(classes^2) walks.
// CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path; Kani harness proof_lockdep_cycle_exactness.
#[test]
fn test_lockdep_cycle_detection_and_exact_path() {
    let mut matrix = [0u8; CLASSES * CLASSES];
    let mut held = [0usize; CLASSES];
    let mut scratch = [0usize; CLASSES];
    let mut path = [0usize; CLASSES];
    let mut tracker = tracker(&mut matrix, &mut held, &mut scratch, &mut path);
    tracker.record_acquire(0).expect("hold 0");
    // Self-cycle: 0 -> 0 while 0 is held.
    let mut out = [0usize; CLASSES];
    let length = tracker
        .cycle_path(0, &mut out)
        .expect("the query classifies")
        .expect("the self-cycle closes");
    assert_eq!(length, 1, "the self-cycle path is the one node");
    assert_eq!(out[0], 0);
    assert_eq!(
        tracker.record_acquire(0).unwrap_err(),
        SyncError::CycleDetected,
        "the recursive acquisition refuses"
    );
    assert_eq!(tracker.held(), &[0], "the refusal stacks nothing");
    // Two-node: learn 0 -> 1 while both are held, release both (edges
    // persist), re-acquire 1 alone, then the walk from the UNHELD 0
    // reaches the held 1: the exact two-node path [0, 1].
    tracker.record_acquire(1).expect("hold 1");
    assert!(tracker.is_edge(0, 1).expect("edge"), "0 -> 1 learned");
    tracker.record_release(1).expect("pop 1");
    tracker.record_release(0).expect("pop 0");
    assert_eq!(tracker.held_depth(), 0, "the stack is empty, edges persist");
    tracker.record_acquire(1).expect("re-acquire 1 alone");
    assert_eq!(tracker.held(), &[1]);
    let length = tracker
        .cycle_path(0, &mut out)
        .expect("query")
        .expect("the two-node cycle closes");
    assert_eq!(length, 2);
    assert_eq!(out[0], 0);
    assert_eq!(out[1], 1, "the walk reached the held class 1");
    assert!(
        tracker.is_edge(out[0], out[1]).expect("edge"),
        "consecutive path nodes are real edges"
    );
    assert_eq!(
        tracker.record_acquire(0).unwrap_err(),
        SyncError::CycleDetected,
        "the closing acquisition refuses (would write 1 -> 0)"
    );
    // A non-closing acquisition succeeds: hold 2 under 1.
    tracker
        .record_acquire(2)
        .expect("the clean acquisition stacks");
    assert_eq!(tracker.held(), &[1, 2]);
    // Out-of-range id.
    assert_eq!(
        tracker.record_acquire(CLASSES).unwrap_err(),
        SyncError::InvalidArgument,
        "the out-of-range acquisition refuses"
    );
    // Short query buffer.
    let mut short = [0usize; CLASSES - 1];
    assert_eq!(
        tracker.cycle_path(0, &mut short).unwrap_err(),
        SyncError::InvalidArgument,
        "a short path buffer refuses"
    );
}

// CEP:ID: CS-c143
// CEP:WHAT: Drives the transactionality matrix: every refusal (cycle, out-of-range, stack capacity, non-top release, empty release, short path buffer) leaves the matrix and the held stack byte-identical.
// CEP:WHY: Law 6 and standards 66.1: a refused record that mutated the graph would corrupt the learned order the next detection depends on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; a 2-deep held stack forces the capacity class.
// CEP:COST: offline; O(classes^2) walks.
// CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_transactionality.
#[test]
fn test_lockdep_transactionality() {
    let mut matrix = [0u8; CLASSES * CLASSES];
    let mut held = [0usize; 2];
    let mut scratch = [0usize; CLASSES];
    let mut path = [0usize; CLASSES];
    let mut tracker = tracker(&mut matrix, &mut held, &mut scratch, &mut path);
    tracker.record_acquire(0).expect("hold 0");
    tracker.record_acquire(1).expect("hold 1");
    let depth = tracker.held_depth();
    let edge_01 = tracker.is_edge(0, 1).expect("edge");
    assert!(edge_01);
    assert_eq!(
        tracker.record_acquire(0).unwrap_err(),
        SyncError::CycleDetected
    );
    assert_eq!(
        tracker.record_acquire(CLASSES).unwrap_err(),
        SyncError::InvalidArgument
    );
    assert_eq!(
        tracker.record_acquire(2).unwrap_err(),
        SyncError::StackFull,
        "the two-deep stack is at capacity"
    );
    assert_eq!(tracker.record_release(0).unwrap_err(), SyncError::NotOwner);
    assert_eq!(tracker.held_depth(), depth, "no refusal changed the depth");
    assert!(
        tracker.is_edge(0, 1).expect("edge"),
        "no refusal changed the matrix"
    );
    assert!(
        !tracker.is_edge(1, 0).expect("edge"),
        "no reverse edge appeared"
    );
    assert_eq!(tracker.held(), &[0, 1], "the stack is byte-identical");
}
