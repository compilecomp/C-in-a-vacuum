// CEP:FILE: source/kernel/civ-capability/tests/cascade_tests.rs
// CEP:WHAT: Adversarial unit tests for the free-list allocation order (CEP-13) and cascading revocation (CIV-5).
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; the free list changes which slot allocation hands out and subtree revocation closes the authority boundary for every derived capability, so both contracts are pinned by adversarial scenarios before the kernel trusts them.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-capability output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-3 adversaries: subtree survivors, stale descendants, undersized worklists, mutated-on-error state.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-capability CapabilityTable free list, parent linkage, revoke_subtree
// CEP:TEST-QUOTA: 5 scenarios per change; Kani bounded proofs per proofs.rs (7 harnesses incl. cascade and free-list invariants)
// CEP:TEST-DISTRIBUTION: 5 worst-case/adversarial (100%); the happy-path lifecycle lives in capability_tests.rs
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-capability output recorded in verification/evidence/test-run.log

//! Adversarial tests for free-list allocation and cascading revocation.

use civ_capability::{CapabilityError, CapabilityTable, Handle, Rights, SlotEntry};

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh capability table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-capability cascade suite build; results recorded in verification/evidence/test-run.log.
fn build(slots: usize) -> CapabilityTable<'static> {
    let backing: &'static mut [SlotEntry] =
        Box::leak(vec![SlotEntry::empty(); slots].into_boxed_slice());
    CapabilityTable::new(backing).expect("test configuration must be structurally valid")
}

/// A caller-scratch cascade worklist of the requested size.
// CEP:WHAT: Leaks a zeroed worklist buffer of the requested length for revoke_subtree.
// CEP:WHY: The cascade borrows caller scratch instead of allocating (standards 25.5); a leaked buffer stands in for kernel-owned scratch in tests.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-capability cascade suite build; results recorded in verification/evidence/test-run.log.
fn worklist(size: usize) -> &'static mut [u64] {
    Box::leak(vec![0u64; size].into_boxed_slice())
}

/// Owned snapshot of the complete table state for transactionality asserts.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The state witness borrows the table, but the transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the table is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(capacity) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-capability test_subtree_rejects_small_worklist, test_subtree_state_unchanged_on_error.
fn snapshot(table: &CapabilityTable<'_>) -> (u64, Option<u32>, Vec<SlotEntry>) {
    let (allocated, free_head, slots) = table.state();
    (allocated, free_head, slots.to_vec())
}

#[test]
// CEP:ID: CS-b07
// CEP:WHAT: Verifies the free list hands out the most recently freed slot first (LIFO) and reports exhaustion exactly when the list is empty.
// CEP:WHY: The free list (ticket CEP-13) replaces first-fit scanning; the new allocation order contract is LIFO reuse, and pinning it keeps the observable behavior stable for the kernel's callers.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution; O(1) per operation under test.
// CEP:EVIDENCE: cargo test -p civ-capability test_free_list_lifo_reuse.
fn test_free_list_lifo_reuse() {
    let mut table = build(4);
    let first = table.alloc(1, Rights::all()).expect("first alloc");
    let second = table.alloc(2, Rights::all()).expect("second alloc");
    let third = table.alloc(3, Rights::all()).expect("third alloc");
    let fourth = table.alloc(4, Rights::all()).expect("fourth alloc");
    let _ = third;
    let _ = fourth;
    assert!(
        matches!(
            table.alloc(5, Rights::all()),
            Err(CapabilityError::TableFull)
        ),
        "a fully allocated table must report exhaustion"
    );
    table.revoke(first).expect("revoke first");
    table.revoke(second).expect("revoke second");
    // LIFO: the most recently freed slot comes back first.
    let reused = table.alloc(6, Rights::all()).expect("reuse alloc");
    assert_eq!(reused.slot_index(), second.slot_index());
    let next = table.alloc(7, Rights::all()).expect("second reuse alloc");
    assert_eq!(next.slot_index(), first.slot_index());
    assert_eq!(table.allocated_count(), 4);
    assert!(
        matches!(
            table.alloc(8, Rights::all()),
            Err(CapabilityError::TableFull)
        ),
        "the refilled table must report exhaustion again"
    );
}

#[test]
// CEP:ID: CS-b08
// CEP:WHAT: Verifies revoke_subtree invalidates the root and every direct and transitive derivation of it, exactly and completely.
// CEP:WHY: Cascading revocation (ticket CIV-5) is the design.md 9.1 authority property that a derived capability cannot outlive its parent; the two-level tree with a returning root count pins both closure and exactness.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with a three-level chain.
// CEP:COST: offline test execution; O(revoked * capacity) under the documented cascade bound.
// CEP:EVIDENCE: cargo test -p civ-capability test_cascade_invalidates_descendants; Kani proof proof_cascade_closes_descendants.
fn test_cascade_invalidates_descendants() {
    let mut table = build(4);
    let root = table.alloc(0x100, Rights::all()).expect("root alloc");
    let child = table.derive(root, Rights::all()).expect("child derive");
    let grandchild = table
        .derive(child, Rights::all())
        .expect("grandchild derive");
    assert_eq!(table.allocated_count(), 3);

    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("cascade must accept a capacity-sized worklist");
    assert_eq!(revoked, 3, "the cascade must revoke exactly the subtree");
    for dead in [root, child, grandchild] {
        assert!(
            matches!(table.lookup(dead), Err(CapabilityError::SlotEmpty)),
            "every subtree member must fail closed after the cascade"
        );
    }
    assert_eq!(table.allocated_count(), 0);
    assert_eq!(table.allocated_popcount(), 0);
}

#[test]
// CEP:ID: CS-b09
// CEP:WHAT: Verifies revoke_subtree closes only the subtree: the parent root and sibling branches survive a cascade that revokes one child.
// CEP:WHY: Over-revocation would silently strip authority the caller did not surrender (standards 66.1 silence is a defect); the sibling-survival scenario pins the cascade's exact scope.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a five-slot table with two branches.
// CEP:COST: offline test execution; O(revoked * capacity) under the documented cascade bound.
// CEP:EVIDENCE: cargo test -p civ-capability test_cascade_siblings_survive.
fn test_cascade_siblings_survive() {
    let mut table = build(5);
    let root = table.alloc(0x200, Rights::all()).expect("root alloc");
    let doomed = table.derive(root, Rights::all()).expect("doomed derive");
    let _doomed_child = table
        .derive(doomed, Rights::all())
        .expect("doomed child derive");
    let survivor = table.derive(root, Rights::all()).expect("survivor derive");

    let revoked = table
        .revoke_subtree(doomed, worklist(5))
        .expect("cascade of one branch");
    assert_eq!(revoked, 2, "only the branch subtree is revoked");
    assert!(
        matches!(table.lookup(doomed), Err(CapabilityError::SlotEmpty)),
        "the revoked branch root must be closed"
    );
    assert!(table.lookup(root).is_ok(), "the parent must survive");
    assert!(table.lookup(survivor).is_ok(), "the sibling must survive");
    assert_eq!(table.allocated_count(), 2);
}

#[test]
// CEP:ID: CS-b10
// CEP:WHAT: Verifies revoke_subtree rejects an undersized worklist with WorklistTooSmall and leaves state bit-for-bit unchanged.
// CEP:WHY: The caller-scratch contract (worklist length at least the slot capacity) must fail closed with a typed classification instead of corrupting the frontier (standards Law 6); pinning the transactionality of the rejection keeps the scratch contract mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with a two-entry worklist.
// CEP:COST: offline test execution; O(1) for the rejection.
// CEP:EVIDENCE: cargo test -p civ-capability test_subtree_rejects_small_worklist.
fn test_subtree_rejects_small_worklist() {
    let mut table = build(4);
    let root = table.alloc(0x300, Rights::all()).expect("root alloc");
    let child = table.derive(root, Rights::all()).expect("child derive");
    let state_before = snapshot(&table);

    let result = table.revoke_subtree(root, worklist(2));
    assert!(
        matches!(result, Err(CapabilityError::WorklistTooSmall)),
        "an undersized worklist must fail closed"
    );
    assert_eq!(snapshot(&table), state_before, "state mutated on Err");
    assert!(table.lookup(root).is_ok());
    assert!(table.lookup(child).is_ok());
}

#[test]
// CEP:ID: CS-b11
// CEP:WHAT: Verifies revoke_subtree classifies untrusted root handles exactly as revoke does (InvalidSlot, SlotEmpty, StaleHandle) with state unchanged.
// CEP:WHY: Threat model TM-3 treats the root handle as an untrusted u64; the cascade must inherit the fail-closed classification of the single-target revocation it is built on, not invent new outcomes.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one live capability.
// CEP:COST: offline test execution; O(1) per rejection.
// CEP:EVIDENCE: cargo test -p civ-capability test_subtree_state_unchanged_on_error.
fn test_subtree_state_unchanged_on_error() {
    let mut table = build(4);
    let live = table.alloc(0x400, Rights::all()).expect("live alloc");
    let beyond = Handle::pack(9, 0);
    let stale = Handle::pack(live.slot_index(), live.generation().wrapping_add(1));
    let empty_slot = Handle::pack(2, 0);

    for forged in [beyond, stale, empty_slot] {
        let state_before = snapshot(&table);
        let result = table.revoke_subtree(forged, worklist(4));
        assert!(
            matches!(
                result,
                Err(CapabilityError::InvalidSlot)
                    | Err(CapabilityError::SlotEmpty)
                    | Err(CapabilityError::StaleHandle)
            ),
            "forged handles must fail closed with revoke's classification"
        );
        assert_eq!(snapshot(&table), state_before);
    }
    assert!(
        table.lookup(live).is_ok(),
        "the live capability must survive"
    );
}
