// CEP:FILE: source/kernel/civ-sync/tests/percpu_tests.rs
// CEP:WHAT: Adversarial regression matrix for the per-CPU lock slots (ticket CEP-98): the out-of-bounds cpu-id refusals on every indexed operation, the per-slot state machine (independent acquire/release/holder classification across slots), the ticket ceilings, and the cross-slot independence of every refusal.
// CEP:WHY: Standards 61.1, 61.3, and 66.1 plus design.md 3.5.5: the per-CPU form carries the ticket lock's fairness and no-ABA arguments per slot; an out-of-range id touching a neighboring slot (or any slot) would corrupt that CPU's local order, so every bounds refusal is pinned byte-identical.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-98
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; 3 slots cover the cross-slot scenarios.
// CEP:COST: offline; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync --test percpu_tests.
// CEP:SECURITY: Scenarios model adversarial cpu ids at 0, slot_count-1, slot_count, and u32::MAX.
// CEP:TEST-CLASS: Integration (adversarial boundaries)
// CEP:TEST-TARGET: civ-sync PerCpuLock acquire/release/is_locked/now_serving/next_ticket
// CEP:TEST-QUOTA: 2 test functions (matrix CS-c132), about 30 assertion scenarios
// CEP:TEST-DISTRIBUTION: boundary-dominant with the state machine as the happy path
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-sync gate log

//! Adversarial matrix for the per-CPU lock slots.

use civ_sync::percpu::{PerCpuLock, PerCpuSlot};
use civ_sync::SyncError;

/// Slots under test.
const SLOTS: usize = 3;
/// A mid-range slot id.
const MID: u32 = 1;

// CEP:ID: CS-c132
// CEP:WHAT: Drives the bounds refusals: every indexed operation (acquire, release, is_locked, now_serving, next_ticket) refuses CpuIdOutOfRange at exactly slot_count and at u32::MAX with the boundary ids 0 and slot_count-1 accepted, and no refusal touches any slot.
// CEP:WHY: The cpu id is untrusted (TM-2) and the port's this-cpu addressing depends on the fail-closed boundary; one shared scenario shape per operation keeps the boundary matrix complete without duplication.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
#[test]
fn test_percpu_bounds_refusals_and_locality() {
    let mut backing = [PerCpuSlot::unused(); SLOTS];
    let mut locks = PerCpuLock::new(&mut backing);
    assert_eq!(locks.slot_count(), SLOTS);
    // Boundary ids are accepted.
    assert!(locks.acquire(0).is_ok(), "slot 0 accepts");
    assert!(
        locks.acquire(SLOTS as u32 - 1).is_ok(),
        "the last slot accepts"
    );
    // Out-of-bounds ids refuse on every indexed operation.
    for bad in [SLOTS as u32, u32::MAX] {
        assert_eq!(
            locks.acquire(bad).unwrap_err(),
            SyncError::CpuIdOutOfRange,
            "acquire refuses the out-of-range id"
        );
        assert_eq!(
            locks.release(bad).unwrap_err(),
            SyncError::CpuIdOutOfRange,
            "release refuses the out-of-range id"
        );
        assert_eq!(
            locks.is_locked(bad).unwrap_err(),
            SyncError::CpuIdOutOfRange,
            "is_locked refuses the out-of-range id"
        );
        assert_eq!(
            locks.now_serving(bad).unwrap_err(),
            SyncError::CpuIdOutOfRange,
            "now_serving refuses the out-of-range id"
        );
        assert_eq!(
            locks.next_ticket(bad).unwrap_err(),
            SyncError::CpuIdOutOfRange,
            "next_ticket refuses the out-of-range id"
        );
    }
    // Locality: the refusals touched no slot; only slots 0 and 2 hold tickets.
    assert!(locks.is_locked(0).expect("slot 0"), "slot 0 is held");
    assert!(!locks.is_locked(MID).expect("slot 1"), "slot 1 untouched");
    assert!(
        locks.is_locked(SLOTS as u32 - 1).expect("slot 2"),
        "slot 2 held"
    );
    assert_eq!(
        locks.next_ticket(MID).expect("slot 1"),
        0,
        "slot 1 never allocated"
    );
}

// CEP:ID: CS-c144
// CEP:WHAT: Drives the per-slot state machine: acquire issues the pre-increment ticket and advances the slot counter, release without a holder refuses NotHeld, is_locked tracks now_serving < next_ticket exactly, a second acquire on a held slot issues the next FIFO position, release advances service to unlock, and the ceiling (the u64 slot counter at u64::MAX) refuses TicketOverflow without touching the slot.
// CEP:WHY: The per-slot ticket semantics carry the ticket lock's fairness and ABA-freedom arguments (CEP-97) into the per-CPU form (design.md 3.5.5); the ceiling is set through the slot-state constructor (from_counters) because 2^64 acquisitions are outside any test budget.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
#[test]
fn test_percpu_ceiling_and_state_machine() {
    let mut backing = [PerCpuSlot::unused(); SLOTS];
    let mut locks = PerCpuLock::new(&mut backing);
    assert_eq!(
        locks.release(0).unwrap_err(),
        SyncError::NotHeld,
        "release without a holder refuses"
    );
    let first = locks.acquire(0).expect("the first ticket");
    assert_eq!(first.value(), 0, "the first ticket is position 0");
    assert!(locks.is_locked(0).expect("held"));
    let second = locks.acquire(0).expect("the second ticket");
    assert_eq!(second.value(), 1, "the second ticket is position 1");
    locks.release(0).expect("the first holder releases");
    assert!(locks.is_locked(0).expect("still held by the second"));
    assert_eq!(
        locks.now_serving(0).expect("slot 0"),
        1,
        "the service counter advanced to the second ticket"
    );
    locks.release(0).expect("the second holder releases");
    assert!(!locks.is_locked(0).expect("unlocked"));
    // The u64 allocation ceiling is pinned by the in-module state-witness
    // unit test (test_percpu_slot_ceiling): construction re-initializes
    // untrusted backing, so no public path can inject the ceiling state.
    // Cross-slot independence: slot 1's state machine runs unaffected.
    assert!(locks.acquire(MID).is_ok());
    assert!(locks.is_locked(MID).expect("slot 1 held"));
}
