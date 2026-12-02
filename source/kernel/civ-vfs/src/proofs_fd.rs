// CEP:FILE: source/kernel/civ-vfs/src/proofs_fd.rs
// CEP:WHAT: The Kani bounded model-checking harness for the descriptor table: generation isolation over the full symbolic u64 handle space (forged and stale handles fail closed without mutation, valid handles resolve to the exact slot, vacancy advances the generation).
// CEP:WHY: design.md 6.2 names the file descriptor table and file handle manager as VFS framework components and CIV-REQ-003 makes the unforgeable-handle contract a mechanical obligation (standards 54.1 FV prime law); the harness discharges it against the shipped source over the whole handle encoding space, modeling the TM-3 forger.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. The harness is excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Declared model bounds: one live descriptor on a symbolic node index, the shipped FD_TABLE_MAX table, and the full u64 handle space; the u16 generation wrap residual is outside the model.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_fd_generation_isolation; the log lands in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary directly: TM-3 arbitrary 64-bit handle values.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vfs --harness proof_fd_generation_isolation
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source (no abstract model) over the full symbolic u64 handle space against a fresh table; the FdTableFull capacity arm and multi-slot occupancy are pinned by the adversarial unit matrix in tests/vfs_table_tests.rs instead of symbolically. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the descriptor table.
//!
//! The harness runs against the same source the kernel ships; bounds
//! are declared per harness and registered in
//! verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::VfsError;
use crate::fd::{
    FdHandle, FdState, FdTable, OpenMode, FD_TABLE_MAX, OPEN_READ_BIT, OPEN_WRITE_BIT,
};

/// The generation a slot carries after its first close.
// CEP:WHAT: The first-reuse generation constant.
// CEP:WHY: The vacancy-advancement assertion needs the expected generation after one close as a named bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A fresh slot starts at generation zero and one vacancy advances it by one.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_fd_generation_isolation.
pub(crate) const PROOF_FIRST_REUSE_GENERATION: u16 = 1;

/// Harness: descriptor generation isolation over the full handle space.
///
/// A fresh table with one live descriptor, then a fully symbolic u64
/// handle: a close attempt either closes exactly the live handle value
/// (and the closed handle is immediately stale; the slot is now
/// vacant) or fails closed as FdForged or FdStale with the table state
/// byte-identical to the before-state (in that arm the live handle is
/// then closed explicitly, so both arms leave the slot vacant through
/// exactly one close). Afterwards the reopened slot mints the advanced
/// generation, the old handle stays stale, and the new handle resolves
/// to the exact node.
// CEP:ID: CS-e23
// CEP:WHAT: Proves forged and stale handles fail closed without mutation and valid handles resolve to the exact slot, over the full symbolic u64 handle space.
// CEP:WHY: Discharges the descriptor integrity contract (design.md 6.2 descriptor table; CIV-REQ-003) against the TM-3 forger: any 64-bit value is either the exact live handle or a typed rejection with no side effects.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: one live descriptor on a symbolic node index, the shipped FD_TABLE_MAX table, and the full u64 handle space; the u16 generation wrap residual is outside the model.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_fd_generation_isolation; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(40)]
fn proof_fd_generation_isolation() {
    let mut table = FdTable::new();
    let node: u32 = kani::any();
    let live = table
        .open(node, OpenMode::read())
        .expect("a fresh table has a free slot");
    let before = table.state();
    let forged: u64 = kani::any();
    match table.close(FdHandle::from_raw(forged)) {
        Ok(()) => {
            assert_eq!(
                forged,
                live.as_raw(),
                "a handle other than the live one closed the slot"
            );
            assert_eq!(
                table.lookup(live).unwrap_err(),
                VfsError::FdStale,
                "the closed handle is not stale immediately after the close"
            );
        }
        Err(error) => {
            assert!(
                matches!(error, VfsError::FdForged | VfsError::FdStale),
                "close returned an error outside the declared set"
            );
            assert!(
                fd_state_equal(&table.state(), &before),
                "a rejected close mutated the table"
            );
            table.close(live).expect("the live handle closes its slot");
            assert_eq!(
                table.lookup(live).unwrap_err(),
                VfsError::FdStale,
                "the closed handle is stale"
            );
        }
    }
    let reopened = table
        .open(node, OpenMode::from_bits(OPEN_READ_BIT | OPEN_WRITE_BIT))
        .expect("the vacated slot is reusable");
    assert_eq!(
        reopened.generation(),
        PROOF_FIRST_REUSE_GENERATION,
        "vacancy did not advance the slot generation"
    );
    assert_eq!(
        table.lookup(live).unwrap_err(),
        VfsError::FdStale,
        "the pre-close handle is not stale after reuse"
    );
    let entry = table.lookup(reopened).expect("the reopened handle is live");
    assert_eq!(
        entry.node, node,
        "lookup resolved to the wrong slot contents"
    );
}

// CEP:WHAT: Reports whether two descriptor-table state witnesses are identical, compared field-wise with slot-count loops so every loop stays inside the declared unwind bound.
// CEP:WHY: The transactional-rejection assert compares the whole table state; the derived array equality lowers to a memcmp whose single loop runs past the harness unwind over the node words, so the witness compares per-field with bounded loops and identical semantics.
// CEP:STATUS: complete
// CEP:FAILURE: none over the shipped table capacity.
// CEP:ASSUMES: Both witnesses come from the same table capacity.
// CEP:COST: O(FD_TABLE_MAX) field-wise compare.
// CEP:EVIDENCE: the no-mutation-on-rejection assert of the harness proof_fd_generation_isolation.
// CEP:SECURITY: reads proof-owned state only.
fn fd_state_equal(left: &FdState, right: &FdState) -> bool {
    for slot in 0..FD_TABLE_MAX {
        if left.generations[slot] != right.generations[slot] {
            return false;
        }
        if left.occupied[slot] != right.occupied[slot] {
            return false;
        }
        if left.nodes[slot] != right.nodes[slot] {
            return false;
        }
        if left.modes[slot] != right.modes[slot] {
            return false;
        }
    }
    true
}
