// CEP:FILE: source/kernel/civ-vmm/src/proofs_levels.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the LA57/levels surface (ticket CEP-99): the 57-bit canonicality predicate against an independent bit-by-bit reference plus the 48-implies-57 partition, the per-mode canonicality dispatch and typed error totality over both modes, the walk geometry (index shifts, leaf-capable levels, index counts) against an independent expected table with bounded slot extraction at every depth of both modes, and the CR4 mode-detection totality (the impossible LA57-without-PAE image refused, every other image mapped to its mode).
// CEP:WHY: design.md 4.5 obligations (no unauthorized mapping) and standards 54.1 (FV prime law) require the mode's authority surface to be discharged mechanically over symbolic inputs: the mode decides which canonicality rule refuses an address and how deep every walk descends, so its exactness at both level counts is the precondition every 4-level and 5-level operation silently relies on.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: full symbolic u64 addresses and CR4 images; both modes selected by a symbolic boolean; per-harness unwind bound 40 covers the bit-by-bit reference loops (at most 16 bit positions) and the five-depth geometry loop; bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the checked arithmetic and the LA57 boundary and walk matrices, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full u64 address and CR4-image spaces and both paging modes.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: full u64 address and CR4-image spaces, both modes, reference loops bounded by the unwind bound; no arena state is involved; unbounded property claims are not made and are the declared FV-1 gap, mitigated by the checked arithmetic and the LA57 boundary and walk matrices (MEM-c13, MEM-c14).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the paging-mode and LA57 surface.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::{
    is_canonical, is_canonical_57, HIGH_BIT, LA57_HIGH_BIT, LA57_SIGN_BIT, PDPT_SHIFT, PD_SHIFT,
    PML4_SHIFT, PML5_SHIFT, PT_SHIFT, SIGN_BIT,
};
use crate::error::VmmError;
use crate::levels::{PageLevels, CR4_LA57_BIT, CR4_PAE_BIT, MAX_INDEX_LEVELS};

/// The five expected 5-level index shifts, indexed by walk depth.
const FIVE_LEVEL_EXPECTED_SHIFTS: [u32; MAX_INDEX_LEVELS] =
    [PML5_SHIFT, PML4_SHIFT, PDPT_SHIFT, PD_SHIFT, PT_SHIFT];
/// The four expected 4-level index shifts, indexed by walk depth.
const FOUR_LEVEL_EXPECTED_SHIFTS: [u32; 4] = [PML4_SHIFT, PDPT_SHIFT, PD_SHIFT, PT_SHIFT];
/// The unwind bound for the bit-by-bit reference loops (17 bit positions at most).
const BIT_LOOP_UNWIND: u32 = 40;

/// Harness: for every u64, the 57-bit canonicality classification equals an
/// independent bit-by-bit reference (bits 57..=63 all equal bit 56), no input
/// panics, and every 48-bit canonical address is also 57-bit canonical (the
/// partition property: the 5-level space's accepted set contains the 4-level
/// space's, and the difference is exactly the fifth level's extra range).
///
/// Property (crate invariant 7, per-mode canonicality): the LA57 predicate
/// is exact and total over the full u64 space, and the mode partition is
/// sound.
///
/// Model bound: full symbolic u64 addresses.
// CEP:ID: MEM-b13
// CEP:WHAT: Kani harness proving the LA57 canonicality predicate equals an independent bit-by-bit reference for every u64 and that 48-bit canonicality implies 57-bit canonicality.
// CEP:WHY: ticket CEP-99; a 5-level space refuses exactly the 57-bit-noncanonical class, so the predicate's exactness is the boundary between accepted PML5 walks and typed refusals (design.md 4.5 no unauthorized mapping), and the partition property is what lets 4-level hierarchies be reused under 5-level spaces without re-validation.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_la57_canonical_partition_exact; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(40)]
fn proof_la57_canonical_partition_exact() {
    let va: u64 = kani::any();
    let classified = is_canonical_57(va);
    let sign = (va >> LA57_SIGN_BIT) & 1;
    let mut index = LA57_HIGH_BIT;
    let mut mismatch = false;
    while index < u64::BITS {
        if ((va >> index) & 1) != sign {
            mismatch = true;
        }
        index += 1;
    }
    assert_eq!(
        classified, !mismatch,
        "the 57-bit classification must equal the bit-by-bit reference"
    );

    // Partition: the 48-bit rule's accepted set is inside the 57-bit rule's.
    if is_canonical(va) {
        assert!(
            is_canonical_57(va),
            "every 48-bit canonical address is 57-bit canonical"
        );
    }
    let _ = BIT_LOOP_UNWIND;
}

/// Harness: for every u64 and both modes, the per-mode canonicality
/// dispatch returns exactly the mode's width rule and the typed error
/// accessor names the mode's own refusal class; no input panics.
///
/// Property (crate invariant 7): the mode is the single authority on which
/// canonicality rule applies, at both level counts.
///
/// Model bound: full symbolic u64 addresses; both modes selected by a
/// symbolic detection result.
// CEP:ID: MEM-b14
// CEP:WHAT: Kani harness proving the per-mode canonicality dispatch and typed-error classification agree with the mode's width predicate for every u64 at both level counts.
// CEP:WHY: ticket CEP-99; every operation classifies addresses through the mode's dispatch (crate invariant 5 fail-closed), so a dispatch that disagreed with the width rule would let a 5-level space accept a 57-bit-noncanonical address or a 4-level space refuse with the wrong typed error (design.md 4.5).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_mode_canonical_dispatch_total; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(40)]
fn proof_mode_canonical_dispatch_total() {
    let la57_enabled: bool = kani::any();
    let mode = PageLevels::from_la57(la57_enabled);
    let va: u64 = kani::any();
    let width_rule = if la57_enabled {
        is_canonical_57(va)
    } else {
        is_canonical(va)
    };
    assert_eq!(
        mode.is_canonical(va),
        width_rule,
        "the dispatch must equal the mode's width rule"
    );
    if !mode.is_canonical(va) {
        let err = mode.canonical_error();
        let expected = if la57_enabled {
            VmmError::NonCanonical57
        } else {
            VmmError::NonCanonical
        };
        assert_eq!(err, expected, "the typed refusal names the mode's class");
    }
}

/// Harness: for every u64 and both modes, the walk geometry is exact
/// against an independent expected-shift table (PML5, PML4, PDPT, PD, PT
/// positions per mode), the slot extraction at every depth is bounded
/// below the table size, the leaf-capable levels are exactly the PDPT and
/// PD depths, and the index count is four or five; no input panics.
///
/// Property (crate invariant 5, bounded indices): the mode's geometry
/// produces in-range table indices and legal leaf placements at both
/// level counts.
///
/// Model bound: full symbolic u64 addresses; both modes selected by a
/// symbolic detection result.
// CEP:ID: MEM-b15
// CEP:WHAT: Kani harness proving the per-mode walk geometry (shift table, index count, leaf-capable depths) against an independent expected table and the boundedness of slot extraction at every depth of both modes.
// CEP:WHY: ticket CEP-99; every map, unmap, protect, query, split, and coalesce names its slots through the mode's geometry, so a depth that resolved to the wrong table level or an out-of-range slot would index outside the hierarchy the hardware walks (design.md 4.5 no invalid page-table entry).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the independent expected tables are the architectural positions named in addr.rs.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_walk_geometry_both_modes; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(40)]
fn proof_walk_geometry_both_modes() {
    let la57_enabled: bool = kani::any();
    let mode = PageLevels::from_la57(la57_enabled);
    let va: u64 = kani::any();
    let expected_count = if la57_enabled {
        MAX_INDEX_LEVELS
    } else {
        FOUR_LEVEL_EXPECTED_SHIFTS.len()
    };
    assert_eq!(mode.index_count(), expected_count);
    for depth in 0..mode.index_count() {
        let shift = mode.shift_at(depth);
        let expected = if la57_enabled {
            FIVE_LEVEL_EXPECTED_SHIFTS[depth]
        } else {
            FOUR_LEVEL_EXPECTED_SHIFTS[depth]
        };
        assert_eq!(shift, expected, "every depth resolves its own field");
        let slot = crate::levels::slot_at(va, shift) as u64;
        assert!(
            slot < crate::entry::ENTRIES_PER_TABLE as u64,
            "the extracted slot is bounded for any address"
        );
        assert_eq!(
            mode.leaf_capable(depth),
            shift == PDPT_SHIFT || shift == PD_SHIFT,
            "only the PDPT and PD depths can hold a PS leaf"
        );
    }
    // Depths at or beyond the mode's count clamp to the deepest shift, so
    // no defensive query can escape the geometry.
    let beyond = mode.index_count();
    assert_eq!(
        mode.shift_at(beyond),
        mode.shift_at(mode.index_count() - 1),
        "out-of-range depths clamp to the deepest shift"
    );
    let _ = SIGN_BIT;
    let _ = HIGH_BIT;
}

/// Harness: for every u64 CR4 image, from_cr4 refuses exactly the
/// structurally impossible LA57-without-PAE combination with
/// InvalidArgument and otherwise selects the mode from_la57 would, and
/// from_la57 is total over both detection results; no input panics.
///
/// Property (crate invariant 5, fail-closed construction): the mode cannot
/// be forged from a contradictory register image.
///
/// Model bound: full symbolic u64 CR4 images.
// CEP:ID: MEM-b16
// CEP:WHAT: Kani harness proving the CR4 mode-detection totality: exactly the LA57-set PAE-clear images are refused, every other image maps to from_la57's mode, and no input panics.
// CEP:WHY: ticket CEP-99; the CR4 image is untrusted input at the model boundary (threat model TM-2), so a contradictory image must classify as InvalidArgument rather than silently selecting 5-level walks over 4-level tables (design.md 4.5 fail closed).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); bits outside LA57 and PAE pass through uninterpreted.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_cr4_mode_detection_total; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(40)]
fn proof_cr4_mode_detection_total() {
    let cr4: u64 = kani::any();
    let la57 = (cr4 & (1u64 << CR4_LA57_BIT)) != 0;
    let pae = (cr4 & (1u64 << CR4_PAE_BIT)) != 0;
    match PageLevels::from_cr4(cr4) {
        Ok(mode) => {
            assert!(
                !(la57 && !pae),
                "the impossible combination must not produce a mode"
            );
            assert_eq!(mode, PageLevels::from_la57(la57));
        }
        Err(err) => {
            assert_eq!(err, VmmError::InvalidArgument);
            assert!(
                la57 && !pae,
                "InvalidArgument is reserved for the impossible combination"
            );
        }
    }
}
