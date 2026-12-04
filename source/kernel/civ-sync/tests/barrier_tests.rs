// CEP:FILE: source/kernel/civ-sync/tests/barrier_tests.rs
// CEP:WHAT: Adversarial regression matrices for the barrier (ticket CEP-98): N-party rendezvous with exactly one leader per release, the FIFO wake set, generation reuse across rendezvous, duplicate-arrival and capacity refusals, the undersized release buffer, and the zero-party construction refusal.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.5 barriers via CIV-REQ-004 make the party threshold, the unique leader, and the generation advance the properties that must be pinned before the scheduler side treats a release as an exact wake-complete event.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test; the generation ceiling is reached through the cfg(test) state witness in src/barrier.rs because 2^64-1 releases are outside any test budget.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-sync; the ceiling unit test test_barrier_generation_overflow_ceiling in src/barrier.rs; Kani harness CS-b62.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: duplicate arrivals, undersized wake buffers, zero-party constructions, and capacity exhaustion.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-sync Barrier, BarrierWait, SyncError
// CEP:TEST-QUOTA: 3 matrix suites in this file (CS-c128) plus the generation-ceiling unit test in src/barrier.rs
// CEP:TEST-DISTRIBUTION: 3 adversarial suites (100%): rendezvous and leader uniqueness, reuse across generations, refusal domain; the happy path is asserted only as the baseline of each matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the barrier.

use civ_sync::{Barrier, SyncError};

/// First arriving thread id.
const TID_A: u64 = 0x101;
/// Second arriving thread id.
const TID_B: u64 = 0x102;
/// Third arriving thread id.
const TID_C: u64 = 0x103;
/// Fourth arriving thread id.
const TID_D: u64 = 0x104;
/// Arrival backing slots (fits parties-1 for parties up to 4).
const ARRIVAL_SLOTS: usize = 3;
/// Parties for the standard rendezvous.
const PARTIES: usize = 3;
/// Parties for the solitary rendezvous.
const SOLO_PARTIES: usize = 1;
/// The first generation value.
const GENERATION_ZERO: u64 = 0;
/// The generation after one release.
const GENERATION_ONE: u64 = 1;
/// The generation after two releases.
const GENERATION_TWO: u64 = 2;
/// The generation after three releases.
const GENERATION_THREE: u64 = 3;
/// Two parked arrivals.
const TWO_PARKED: usize = 2;

#[test]
// CEP:ID: CS-c128
// CEP:WHAT: Drives the rendezvous core: two non-leader waits park behind their epochs, the third wait is the exactly-one leader that drains the FIFO wake set and advances the generation, a zero-party barrier is refused at construction, a duplicate arrival is refused without counting, and an undersized leader buffer is refused without arriving.
// CEP:WHY: design.md 3.5 barriers; the rendezvous contract is exactly the threshold accounting (the leader is the parties-th arrival) plus the exact wake set the scheduler side consumes, and the construction/duplicate/buffer refusals are the fail-closed boundaries a hostile caller probes.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 3-party barrier over a 3-slot backing.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness.
fn test_barrier_rendezvous_and_leader_uniqueness() {
    let mut zero_backing = [0u64; ARRIVAL_SLOTS];
    assert_eq!(
        Barrier::new(0, &mut zero_backing).unwrap_err(),
        SyncError::InvalidArgument,
        "a zero-party barrier can never release and is refused"
    );
    let mut backing = [0u64; ARRIVAL_SLOTS];
    let mut barrier = Barrier::new(PARTIES, &mut backing).expect("parties");
    assert_eq!(barrier.parties(), PARTIES);
    assert_eq!(barrier.generation(), GENERATION_ZERO);
    let mut released = [0u64; ARRIVAL_SLOTS];
    let first = barrier.wait(TID_A, &mut released).expect("arrival");
    assert!(!first.is_leader(), "the first arrival parks");
    assert_eq!(first.epoch(), GENERATION_ZERO);
    assert_eq!(barrier.waiting(), 1);
    let second = barrier.wait(TID_B, &mut released).expect("arrival");
    assert!(!second.is_leader(), "the second arrival parks");
    assert_eq!(second.epoch(), GENERATION_ZERO);
    assert_eq!(barrier.waiting(), TWO_PARKED);
    assert_eq!(
        barrier.wait(TID_A, &mut released).unwrap_err(),
        SyncError::DuplicateWaiter,
        "a re-arriving id cannot double-count toward the threshold"
    );
    assert_eq!(barrier.waiting(), TWO_PARKED, "the duplicate never parks");
    let mut tight = [0u64; 1];
    assert_eq!(
        barrier.wait(TID_C, &mut tight).unwrap_err(),
        SyncError::InvalidArgument,
        "a leader buffer smaller than the wake set is refused"
    );
    assert_eq!(
        (barrier.waiting(), barrier.generation()),
        (TWO_PARKED, GENERATION_ZERO),
        "the undersized-buffer refusal arrives nothing"
    );
    let leader = barrier.wait(TID_C, &mut released).expect("release");
    assert!(leader.is_leader(), "the parties-th arrival is the leader");
    assert_eq!(leader.epoch(), GENERATION_ZERO, "the released epoch");
    assert_eq!(
        (released[0], released[1]),
        (TID_A, TID_B),
        "the wake set is the FIFO arrival order"
    );
    assert_eq!(barrier.generation(), GENERATION_ONE);
    assert_eq!(barrier.waiting(), 0, "the release drains the arrivals");
}

#[test]
// CEP:ID: CS-c135
// CEP:WHAT: Drives generation reuse: three consecutive rendezvous on the same barrier advance the generation by exactly one each, every cycle has its own exactly-one leader and wake set, and a solitary (parties-1) barrier releases on every wait.
// CEP:WHY: design.md 3.5 barriers; reuse across generations is the contract that makes one barrier object a repeated rendezvous (the stale-epoch-never-validates property), and the parties-1 form is the boundary where the leader drains nothing.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; 3-party and 1-party barriers over 3-slot backings.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_barrier_reuse_across_generations.
fn test_barrier_reuse_across_generations() {
    let mut backing = [0u64; ARRIVAL_SLOTS];
    let mut barrier = Barrier::new(PARTIES, &mut backing).expect("parties");
    let mut released = [0u64; ARRIVAL_SLOTS];
    let mut cycle = 0;
    while cycle < PARTIES_ROUNDS {
        let base_epoch = barrier.generation();
        let first = barrier.wait(TID_A, &mut released).expect("arrival");
        assert_eq!(first.epoch(), base_epoch);
        assert!(!first.is_leader());
        let second = barrier.wait(TID_B, &mut released).expect("arrival");
        assert_eq!(second.epoch(), base_epoch);
        let leader = barrier.wait(TID_C, &mut released).expect("release");
        assert!(leader.is_leader());
        assert_eq!(leader.epoch(), base_epoch, "all parties share the epoch");
        assert_eq!(
            (released[0], released[1]),
            (TID_A, TID_B),
            "every cycle wakes its own arrivals"
        );
        assert_eq!(barrier.generation(), base_epoch + 1);
        assert_eq!(barrier.waiting(), 0);
        cycle += 1;
    }
    assert_eq!(barrier.generation(), GENERATION_THREE);
    let mut solo_backing = [0u64; ARRIVAL_SLOTS];
    let mut solo = Barrier::new(SOLO_PARTIES, &mut solo_backing).expect("solo parties");
    let mut drained = [0u64; ARRIVAL_SLOTS];
    let alone = solo.wait(TID_D, &mut drained).expect("solo release");
    assert!(
        alone.is_leader(),
        "a solitary barrier releases on every wait"
    );
    assert_eq!(alone.epoch(), GENERATION_ZERO);
    assert_eq!(solo.generation(), GENERATION_ONE);
    assert_eq!(solo.waiting(), 0, "the solitary leader drains nothing");
    let again = solo.wait(TID_D, &mut drained).expect("solo release");
    assert!(
        again.is_leader(),
        "the same id can lead the next generation"
    );
    assert_eq!(again.epoch(), GENERATION_ONE);
    assert_eq!(solo.generation(), GENERATION_TWO);
}

/// Rendezvous cycles driven by the reuse matrix.
const PARTIES_ROUNDS: u32 = 3;

#[test]
// CEP:ID: CS-c136
// CEP:WHAT: Drives the refusal domain: an undersized arrival backing surfaces as QueueFull before the leader count is ever reached, the refusal leaves the generation and arrivals unchanged, and the generation-ceiling refusal is pinned by the cfg(test) unit witness.
// CEP:WHY: design.md 3.5 barriers; capacity exhaustion must be a typed refusal rather than a silent overwrite of a parked arrival (a lost participant), and the transactional check pins that a refused arrival never advances the release accounting.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; a 2-slot backing below the parties-1 requirement of a 4-party barrier.
// CEP:COST: offline test execution; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_barrier_refusal_domain; src/barrier.rs test_barrier_generation_overflow_ceiling.
fn test_barrier_refusal_domain() {
    let mut short_backing = [0u64; TWO_PARKED];
    let mut starved = Barrier::new(PARTIES + 1, &mut short_backing).expect("parties");
    let mut released = [0u64; TWO_PARKED];
    assert!(!starved
        .wait(TID_A, &mut released)
        .expect("arrival")
        .is_leader());
    assert!(!starved
        .wait(TID_B, &mut released)
        .expect("arrival")
        .is_leader());
    assert_eq!(
        starved.wait(TID_C, &mut released).unwrap_err(),
        SyncError::QueueFull,
        "a backing shorter than parties-1 refuses the next arrival"
    );
    assert_eq!(
        (starved.waiting(), starved.generation()),
        (TWO_PARKED, GENERATION_ZERO),
        "the capacity refusal is transactional"
    );
    let mut backing = [0u64; ARRIVAL_SLOTS];
    let mut barrier = Barrier::new(PARTIES, &mut backing).expect("parties");
    assert!(!barrier
        .wait(TID_A, &mut released)
        .expect("arrival")
        .is_leader());
    assert!(!barrier
        .wait(TID_B, &mut released)
        .expect("arrival")
        .is_leader());
    let before = (barrier.waiting(), barrier.generation());
    assert_eq!(
        barrier.wait(TID_A, &mut released).unwrap_err(),
        SyncError::DuplicateWaiter
    );
    assert_eq!(
        (barrier.waiting(), barrier.generation()),
        before,
        "the duplicate refusal is transactional"
    );
    let mut tight = [0u64; 1];
    assert_eq!(
        barrier.wait(TID_C, &mut tight).unwrap_err(),
        SyncError::InvalidArgument,
        "the leader buffer pre-check precedes any mutation"
    );
    assert_eq!(
        (barrier.waiting(), barrier.generation()),
        before,
        "the buffer refusal is transactional"
    );
}
