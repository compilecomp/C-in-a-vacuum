// CEP:FILE: source/kernel/civ-sync/tests/rcu_tests.rs
// CEP:WHAT: Adversarial regression matrix for the RCU/epoch reclamation model (ticket CEP-98): the nesting bound and unbalanced-exit refusal, the grace epoch advance gated on nesting == 0, the defer/reclaim lifecycle with the strict-older prefix gate, the ring wrap of the deferred queue, and the transactionality of every refusal.
// CEP:WHY: Standards 61.1, 61.3, and 66.1 plus design.md 3.5.4/3.5.7: the reclamation-safety mandate ("does not reclaim an object visible to a valid reader") is exactly the strict-older prefix property; a reclaim that drained past a live reader's epoch would be a use-after-free, so the grace gate and the no-truncation refusal are pinned end to end.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-98
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; a 4-entry deferred backing covers the wrap scenarios.
// CEP:COST: offline; O(count) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync --test rcu_tests.
// CEP:SECURITY: Scenarios model adversarial callers: unbalanced unlocks, nested readers blocking grace, undersized reclaim buffers, and capacity pressure.
// CEP:TEST-CLASS: Integration (adversarial boundaries)
// CEP:TEST-TARGET: civ-sync Rcu read_lock/read_unlock/synchronize/defer/reclaim/reclaimable
// CEP:TEST-QUOTA: 4 test functions (matrix CS-c133), about 45 assertion scenarios
// CEP:TEST-DISTRIBUTION: refusal-dominant with the grace lifecycle as the happy path
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync gate log

//! Adversarial matrix for the RCU/epoch reclamation model.

use civ_sync::rcu::{DeferredEntry, Rcu, RCU_NESTING_LIMIT};
use civ_sync::SyncError;

/// Deferred-queue capacity for the scenarios.
const DEFERRED_SLOTS: usize = 4;
/// A deferred cookie value.
const COOKIE_A: u64 = 0xaa;
/// A second cookie.
const COOKIE_B: u64 = 0xbb;
/// A third cookie.
const COOKIE_C: u64 = 0xcc;

// CEP:ID: CS-c133
// CEP:WHAT: Drives the nesting bound: read_lock nests up to RCU_NESTING_LIMIT with the epoch snapshot constant while nested, the limit + 1 entry refuses RecursionLimit, each read_unlock decrements exactly, the unbalanced exit at zero refuses NotHeld, and synchronize refuses to advance (Ok(false)) while any nesting is live.
// CEP:WHY: The nesting counter is the grace detector's input (design.md 3.5.4); a wrapped or underflowed counter would corrupt every later grace decision into an early reclaim.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_rcu_nesting_bound.
#[test]
fn test_rcu_nesting_bound() {
    let mut backing = [DeferredEntry::vacant(); DEFERRED_SLOTS];
    let mut rcu = Rcu::new(&mut backing);
    assert_eq!(rcu.nesting(), 0);
    let snapshot = rcu.read_lock().expect("the first entry");
    assert_eq!(snapshot, 0, "the epoch snapshot is the initial epoch");
    let nested = rcu.read_lock().expect("the nested entry");
    assert_eq!(nested, snapshot, "the snapshot is stable while nested");
    assert_eq!(rcu.nesting(), 2);
    assert!(
        !rcu.synchronize().expect("the query"),
        "grace is pending while a reader is nested"
    );
    rcu.read_unlock().expect("the nested exit");
    rcu.read_unlock().expect("the outer exit");
    assert_eq!(
        rcu.read_unlock().unwrap_err(),
        SyncError::NotHeld,
        "the unbalanced exit refuses"
    );
    assert_eq!(rcu.nesting(), 0, "the refusals never move the counter");
    // The nesting limit: enter RCU_NESTING_LIMIT times, then the next entry
    // refuses (the counter is exercised through the public path; the limit
    // is a named constant, so the loop is bounded and fast).
    let mut deep = [DeferredEntry::vacant(); DEFERRED_SLOTS];
    let mut deep_rcu = Rcu::new(&mut deep);
    for _ in 0..RCU_NESTING_LIMIT {
        deep_rcu.read_lock().expect("the bounded nest");
    }
    assert_eq!(
        deep_rcu.read_lock().unwrap_err(),
        SyncError::RecursionLimit,
        "the limit + 1 entry refuses"
    );
    assert_eq!(
        deep_rcu.nesting(),
        RCU_NESTING_LIMIT,
        "the refusal leaves the nesting at the limit"
    );
}

// CEP:ID: CS-c145
// CEP:WHAT: Drives the grace lifecycle: synchronize advances exactly one epoch when no reader is nested, entries deferred at the old epoch become reclaimable (strict-older prefix), entries deferred at the new epoch stay retained, reclaim drains exactly the prefix FIFO with the undersized-buffer refusal, and the deferred capacity refuses DeferredFull.
// CEP:WHY: design.md 3.5.4's deferred destructor execution with the 3.5.7 visibility objective: the strict-older comparison is the exact grace gate, and the FIFO prefix drain with no truncation is the completeness half.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count) per reclaim.
// CEP:EVIDENCE: cargo test -p civ-sync test_rcu_grace_and_deferred_reclaim.
#[test]
fn test_rcu_grace_and_deferred_reclaim() {
    let mut backing = [DeferredEntry::vacant(); DEFERRED_SLOTS];
    let mut rcu = Rcu::new(&mut backing);
    rcu.defer(COOKIE_A).expect("defer at epoch 0");
    rcu.defer(COOKIE_B).expect("defer at epoch 0");
    assert_eq!(
        rcu.reclaimable(),
        0,
        "same-epoch entries are not grace-passed"
    );
    let mut short = [0u64; 1];
    assert_eq!(
        rcu.reclaim(&mut short)
            .expect("the empty prefix drains as zero"),
        0,
        "nothing is reclaimable at the same epoch: the drain is a zero, not a refusal"
    );
    assert_eq!(rcu.deferred_len(), 2, "the zero drain retains the entries");
    assert!(
        rcu.synchronize().expect("the advance"),
        "the quiescent state advances the epoch"
    );
    assert_eq!(rcu.epoch(), 1);
    assert_eq!(rcu.reclaimable(), 2, "both old-epoch entries passed grace");
    rcu.defer(COOKIE_C).expect("defer at epoch 1");
    assert_eq!(rcu.reclaimable(), 2, "the new-epoch entry stays retained");
    let mut reclaimed = [0u64; DEFERRED_SLOTS];
    let count = rcu.reclaim(&mut reclaimed).expect("the prefix drain");
    assert_eq!(count, 2);
    assert_eq!(reclaimed[..count], [COOKIE_A, COOKIE_B], "the FIFO order");
    assert_eq!(
        rcu.deferred_len(),
        1,
        "the new-epoch entry survives the drain"
    );
    assert_eq!(
        rcu.reclaimable(),
        0,
        "the new-epoch entry is not reclaimable yet"
    );
    // Capacity: fill the remaining slots.
    rcu.defer(COOKIE_A).expect("refill 1");
    rcu.defer(COOKIE_B).expect("refill 2");
    rcu.defer(COOKIE_C).expect("refill 3");
    assert_eq!(
        rcu.defer(COOKIE_A).unwrap_err(),
        SyncError::DeferredFull,
        "the capacity refusal is typed backpressure"
    );
    assert_eq!(rcu.deferred_len(), DEFERRED_SLOTS);
}

// CEP:ID: CS-c146
// CEP:WHAT: Drives the prefix invariant across ring wrap: four defers at epoch 0, one synchronize, then the drain of the full queue (the head wraps through the ring) with exact FIFO order and an empty-but-reusable queue.
// CEP:WHY: The deferred ring's wrap arithmetic (head = wrap(head + count)) is the only place an index error could hide; draining the exact capacity after a full fill exercises every wrap cell.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count).
// CEP:EVIDENCE: cargo test -p civ-sync test_rcu_prefix_invariant_and_wrap.
#[test]
fn test_rcu_prefix_invariant_and_wrap() {
    let mut backing = [DeferredEntry::vacant(); DEFERRED_SLOTS];
    let mut rcu = Rcu::new(&mut backing);
    for cookie in [COOKIE_A, COOKIE_B, COOKIE_C, COOKIE_A] {
        rcu.defer(cookie).expect("fill the ring");
    }
    rcu.synchronize().expect("the grace advance");
    let mut reclaimed = [0u64; DEFERRED_SLOTS];
    let count = rcu.reclaim(&mut reclaimed).expect("the full drain");
    assert_eq!(count, DEFERRED_SLOTS);
    assert_eq!(
        reclaimed[..count],
        [COOKIE_A, COOKIE_B, COOKIE_C, COOKIE_A],
        "the wrap preserves the FIFO order"
    );
    assert_eq!(rcu.deferred_len(), 0);
    // The drained ring is reusable.
    rcu.defer(COOKIE_B).expect("the reuse defer");
    assert_eq!(rcu.deferred_len(), 1);
    assert_eq!(rcu.reclaimable(), 0, "the reused slot is same-epoch");
}

// CEP:ID: CS-c147
// CEP:WHAT: Drives the transactionality matrix: with a grace-passed prefix pending, the undersized reclaim buffer refuses InvalidArgument leaving the epoch, nesting, and deferred FIFO byte-identical; the pending synchronize (nested reader) mutates nothing; and after the real grace the full drain takes exactly the prefix in FIFO order.
// CEP:WHY: Law 6 and standards 66.1: a refusal that mutated the epoch or the deferred queue would corrupt the grace accounting silently — the exact early-reclaim defect class.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(count).
// CEP:EVIDENCE: cargo test -p civ-sync test_rcu_transactionality.
#[test]
fn test_rcu_transactionality() {
    let mut backing = [DeferredEntry::vacant(); DEFERRED_SLOTS];
    let mut rcu = Rcu::new(&mut backing);
    // Grace-passed prefix: defer at epoch 0, exit the reader, advance.
    rcu.read_lock().expect("nest");
    let snapshot = rcu.read_lock().expect("the nested snapshot");
    assert_eq!(snapshot, 0);
    rcu.read_unlock().expect("the nested exit");
    rcu.read_unlock().expect("the outer exit");
    rcu.defer(COOKIE_A).expect("defer at epoch 0");
    rcu.defer(COOKIE_B).expect("defer at epoch 0");
    assert!(rcu.synchronize().expect("the advance"));
    assert_eq!(rcu.reclaimable(), 2, "the prefix is grace-passed");
    // The refusal witness: every observable field before and after.
    let witness = (
        rcu.epoch(),
        rcu.nesting(),
        rcu.deferred_len(),
        rcu.reclaimable(),
    );
    let mut full = [0u64; DEFERRED_SLOTS];
    assert_eq!(
        rcu.reclaim(&mut full[..1]).unwrap_err(),
        SyncError::InvalidArgument,
        "the undersized buffer refuses once the prefix exists"
    );
    assert_eq!(
        (
            rcu.epoch(),
            rcu.nesting(),
            rcu.deferred_len(),
            rcu.reclaimable()
        ),
        witness,
        "the refusal leaves the epoch, nesting, and queue byte-identical"
    );
    // A nested reader blocks the NEXT grace without mutating anything.
    rcu.read_lock().expect("re-nest");
    rcu.defer(COOKIE_C).expect("defer at epoch 1");
    let witness2 = (
        rcu.epoch(),
        rcu.nesting(),
        rcu.deferred_len(),
        rcu.reclaimable(),
    );
    assert!(
        !rcu.synchronize().expect("the pending query"),
        "grace is pending while the reader is nested"
    );
    assert_eq!(
        (
            rcu.epoch(),
            rcu.nesting(),
            rcu.deferred_len(),
            rcu.reclaimable()
        ),
        witness2,
        "the pending query mutates nothing"
    );
    // The unbalanced exit refusal (against the post-exit state).
    rcu.read_unlock().expect("the exit");
    let witness3 = (
        rcu.epoch(),
        rcu.nesting(),
        rcu.deferred_len(),
        rcu.reclaimable(),
    );
    assert_eq!(
        rcu.read_unlock().unwrap_err(),
        SyncError::NotHeld,
        "the unbalanced exit refuses"
    );
    assert_eq!(
        (
            rcu.epoch(),
            rcu.nesting(),
            rcu.deferred_len(),
            rcu.reclaimable()
        ),
        witness3,
        "the NotHeld refusal mutates nothing"
    );
    // The full drain after the nested reader left: exactly the epoch-0
    // prefix in FIFO order, the epoch-1 entry retained.
    let count = rcu.reclaim(&mut full).expect("the prefix drain");
    assert_eq!(count, 2);
    assert_eq!(full[..count], [COOKIE_A, COOKIE_B], "the FIFO order");
    assert_eq!(rcu.deferred_len(), 1, "the epoch-1 entry is retained");
    assert_eq!(rcu.reclaimable(), 0);
}
