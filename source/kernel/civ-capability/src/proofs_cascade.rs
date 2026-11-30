// CEP:FILE: source/kernel/civ-capability/src/proofs_cascade.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the cascade and state-integrity increment: subtree closure over the derivation tree, free-list integrity over interleaved operations, and the transactionality of every fallible capability operation including cascading revocation.
// CEP:WHY: Cascading revocation (ticket CIV-5) and the intrusive free list (ticket CEP-13) change the authority boundary's hot paths; the closure and integrity properties must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law), and the cascade file is split from proofs.rs to honor the 62.5.1 line limits.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: table capacity is fixed per harness (4 slots), generation counters are u32, per-harness unwind bounds are declared via #[kani::unwind] (annotated on every harness), and handle, rights, and object inputs are symbolic over their declared ranges. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus tests, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-capability; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-3 adversary with kani::any over full u64 handle and rights ranges.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-capability
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 4-slot tables, u32 generations, three-level derivation trees, single-step cascade semantics; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the cascade increment.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::CapabilityError;
use crate::rights::Rights;
use crate::table::{CapabilityTable, Handle, SlotEntry};

/// Slot capacity used by every harness.
const CAPACITY: usize = 4;

/// Harness: revoking a root closes every direct and transitive derivation of
/// it, revokes exactly the subtree, and reuse cannot revive any member.
///
/// Property (design.md 9.1 cascading revocation, ticket CIV-5): after
/// revoke_subtree(root) succeeds, no handle of the subtree resolves again.
///
/// Model bound: 4-slot table; three-level derivation chain; capacity-sized
/// worklist.
// CEP:ID: CS-b05
// CEP:WHAT: Kani harness proving subtree closure: the cascade revokes exactly the derivation tree of the root and every member stays closed after slot reuse.
// CEP:WHY: A derived capability must not outlive its parent's revocation (design.md 9.1, threat model TM-3); closure, exactness of the revoked count, and post-reuse staleness are all pinned over symbolic object identities in one harness.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-capability; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(16)]
fn proof_cascade_closes_descendants() {
    let mut backing = [SlotEntry::empty(); CAPACITY];
    let mut table = CapabilityTable::new(&mut backing).unwrap();
    let root = table.alloc(kani::any(), Rights::all()).unwrap();
    let child = table.derive(root, Rights::all()).unwrap();
    let grandchild = table.derive(child, Rights::all()).unwrap();
    assert_eq!(
        table.allocated_count(),
        3,
        "chain setup must fill three slots"
    );

    let mut worklist = [0u64; CAPACITY];
    let revoked = table.revoke_subtree(root, &mut worklist).unwrap();
    assert_eq!(revoked, 3, "the cascade must revoke exactly the subtree");
    for member in [root, child, grandchild] {
        assert!(
            matches!(table.lookup(member), Err(CapabilityError::SlotEmpty)),
            "every subtree member must fail closed after the cascade"
        );
    }
    assert_eq!(table.allocated_count(), 0);
    assert_eq!(table.allocated_popcount(), 0);

    // Reuse cannot revive any member: the free list is LIFO, so the most
    // recently revoked slot (the grandchild's) is reused first; whichever
    // slot is reused, every member stays closed for good, classified stale
    // for the reused slot and empty for the rest.
    let fresh = table.alloc(kani::any(), Rights::all()).unwrap();
    for member in [root, child, grandchild] {
        let expected = if member.slot_index() == fresh.slot_index() {
            CapabilityError::StaleHandle
        } else {
            CapabilityError::SlotEmpty
        };
        assert!(
            matches!(table.lookup(member), Err(err) if err == expected),
            "member classification diverged after slot reuse"
        );
    }
    assert_eq!(table.allocated_count(), 1);
}

/// Harness: over interleaved symbolic operations, the intrusive free list
/// covers exactly the unallocated slots, each exactly once, with no
/// allocated slot on it, and the chain length equals the free count.
///
/// Property (crate invariant 5, free-list integrity).
///
/// Model bound: 4-slot table; four nondeterministically chosen operations.
// CEP:ID: CS-b06
// CEP:WHAT: Kani harness proving free-list integrity: the chain from free_head visits exactly the free slots once each, never an allocated slot, and the chain length equals capacity minus allocated.
// CEP:WHY: The O(1) allocation path (ticket CEP-13) trusts the free list; the chain-walk witness checks the invariant after every symbolic operation interleaving, making counter drift and chain corruption detectable corruption rather than silent failure (standards 66.1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-capability; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(16)]
fn proof_free_list_covers_free_slots() {
    let mut backing = [SlotEntry::empty(); CAPACITY];
    let mut table = CapabilityTable::new(&mut backing).unwrap();
    let mut live: Option<Handle> = None;

    let mut step = 0;
    while step < 4 {
        let operation: u8 = kani::any();
        match operation % 3 {
            0 => {
                if live.is_none() {
                    if let Ok(handle) = table.alloc(0, Rights::all()) {
                        live = Some(handle);
                    }
                }
            }
            1 => {
                if let Some(handle) = live {
                    assert!(table.revoke(handle).is_ok());
                    live = None;
                }
            }
            _ => {
                // Chain walk: every visited slot is free, none repeats, and
                // the walk length equals the independently-derived free count.
                let mut seen_mask: u32 = 0;
                let mut visited = 0;
                let mut cursor = table.free_head;
                while let Some(index) = cursor {
                    let slot_index = index as usize;
                    assert!(slot_index < CAPACITY, "free list escapes the table");
                    assert!(
                        !table.slots[slot_index].allocated,
                        "allocated slot on the free list"
                    );
                    let bit = 1u32 << slot_index;
                    assert_eq!(seen_mask & bit, 0, "free list revisits a slot");
                    seen_mask |= bit;
                    visited += 1;
                    cursor = table.slots[slot_index].next_free;
                }
                assert_eq!(
                    visited as u64,
                    table.capacity() - table.allocated_count(),
                    "chain length diverged from the free count"
                );
                assert_eq!(
                    table.allocated_count(),
                    table.allocated_popcount(),
                    "accounting drifted from slot occupancy"
                );
            }
        }
        step += 1;
    }
    assert_eq!(
        table.allocated_count(),
        table.allocated_popcount(),
        "final state drifted from slot occupancy"
    );
}

/// Harness: transactionality of every fallible capability operation,
/// including cascading revocation (CEP-SMT-01 PROFILE: TRANSACTIONALITY).
///
/// Property (CEP-SMT-01 2.1): for every fallible operation,
/// `R = Err => S1 == S0` where the state comparison covers every mutable
/// field: all slot entries (rights, object, generation, parent, free-list
/// link, occupancy), the accounting counter, and the free-list head.
///
/// Model bound: 4-slot table, symbolic operation sequence over the
/// four-operation space (alloc, derive, revoke, revoke_subtree) with
/// symbolic handles and rights.
// CEP:ID: CS-a15
// CEP:WHAT: Kani harness proving transactionality of every fallible capability operation, including cascading revocation, per the CEP-SMT-01 transactionality profile.
// CEP:WHY: The state comparison covers all slot entries (parent and free-list link included), the accounting counter, and the free-list head; symbolic alloc, derive, revoke, and revoke_subtree over symbolic handles and rights discharge the failed-operation-preserves-state obligation for the authority boundary.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Bounded model: 4-slot table, one live capability, three symbolic operations over the four-operation space (see verification/smt/ reports).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-capability; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); report in verification/smt/CS-a15.report.md.
#[kani::proof]
#[kani::unwind(16)]
fn proof_operations_are_transactional() {
    let mut backing = [SlotEntry::empty(); CAPACITY];
    let mut table = CapabilityTable::new(&mut backing).unwrap();
    let live = table.alloc(0xABCD, Rights::all()).unwrap();

    let mut snapshot_slots = [SlotEntry::empty(); CAPACITY];
    snapshot_slots.copy_from_slice(table.slots);
    let mut step = 0;
    while step < 3 {
        snapshot_slots.copy_from_slice(table.slots);
        let snapshot_allocated = table.allocated;
        let snapshot_free_head = table.free_head;

        let operation: u8 = kani::any();
        let handle = Handle::pack(kani::any(), kani::any());
        let rights = Rights::from_raw(kani::any());
        let mut worklist = [0u64; CAPACITY];
        let result = match operation % 4 {
            0 => table.alloc(kani::any(), rights).map(|h| h.as_raw()),
            1 => table.derive(handle, rights).map(|h| h.as_raw()),
            2 => table.revoke(handle).map(|_| 0),
            _ => table
                .revoke_subtree(handle, &mut worklist)
                .map(|count| count as u64),
        };
        if result.is_err() {
            // CEP-SMT-01 transactionality predicate over the complete state.
            assert_eq!(table.slots, &snapshot_slots, "slots mutated on Err");
            assert_eq!(
                table.allocated, snapshot_allocated,
                "counter mutated on Err"
            );
            assert_eq!(
                table.free_head, snapshot_free_head,
                "free list mutated on Err"
            );
        }
        let _ = live;
        step += 1;
    }
}
