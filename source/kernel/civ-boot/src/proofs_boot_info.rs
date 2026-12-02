// CEP:FILE: source/kernel/civ-boot/src/proofs_boot_info.rs
// CEP:WHAT: The boot-info region validity harness for the bootloader model: two symbolic firmware regions from the base and length menus with fully symbolic kind bytes and a fully symbolic entry point are built into a handoff, and acceptance is the exact iff of the entry, overflow, classification, and disjoint-usable conditions with the exact first-failing reject classification.
// CEP:WHY: design.md 2.1 (every firmware-provided structure validated before use) and 2.2 (memory-map handoff) make the firmware memory-map validation a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped handoff over bounded symbolic firmware regions (threat model TM-1), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: two regions from a four-base menu (zero, two pages, the domain top) and a three-length menu (empty, one page, two pages), fully symbolic kind bytes and entry; the region list is never empty by construction.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_boot_info_regions_valid; per-harness logs at integration in verification/evidence/kani/; status per the proof registry.
// CEP:SECURITY: Harnesses model adversarial firmware inputs with kani::any over the declared bounds (security/threat_model.md TM-1).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-boot --harness proof_boot_info_regions_valid
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: two regions from the four-base and three-length menus; three-region maps and usable-covering-reserved scenarios are covered by the adversarial unit matrix in tests/boot_tests.rs. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! The boot-info region validity harness (see `proofs.rs` for the
//! shared harness codecs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::boot_info::{BootInfo, RawRegion, REGION_TAG_USABLE};
use crate::error::BootError;
use crate::page_build::PAGE_SIZE;

/// Region count of the boot-info harness.
pub(crate) const H5_REGION_COUNT: usize = 2;
/// Base menu size of the boot-info harness.
pub(crate) const H5_BASE_COUNT: usize = 4;
/// Base menu of the boot-info harness: zero, two pages, and the domain top.
pub(crate) const H5_BASES: [u64; H5_BASE_COUNT] = [0, PAGE_SIZE, PAGE_SIZE * 2, u64::MAX];
/// Length menu size of the boot-info harness.
pub(crate) const H5_LENGTH_COUNT: usize = 3;
/// Length menu of the boot-info harness: empty, one page, two pages.
pub(crate) const H5_LENGTHS: [u64; H5_LENGTH_COUNT] = [0, PAGE_SIZE, PAGE_SIZE * 2];

// CEP:WHAT: Oracle region-overflow classification for one region.
// CEP:WHY: The boot-info harness's first-failure oracle needs the overflow check as its own computation.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Checked u64 addition semantics.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_boot_info_regions_valid.
fn h5_overflow(base: u64, length: u64) -> bool {
    base.checked_add(length).is_none()
}

// CEP:WHAT: Oracle usable-region classification for one kind tag.
// CEP:WHY: The disjoint-usable law in the oracle keys on the raw tag byte, independent of the shipped enum mapping.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: The usable firmware tag constant.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_boot_info_regions_valid.
fn h5_usable(kind: u8) -> bool {
    kind == REGION_TAG_USABLE
}

// CEP:WHAT: Oracle range-intersection predicate for two memory regions.
// CEP:WHY: The disjoint-usable law appears in the harness as its own half-open comparison with the empty-region guard.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Half-open ranges; empty regions never intersect.
// CEP:COST: O(1); two u128 additions and up to four comparisons.
// CEP:EVIDENCE: proof_boot_info_regions_valid.
fn h5_overlap(outer: RawRegion, inner: RawRegion) -> bool {
    if outer.length == 0 || inner.length == 0 {
        return false;
    }
    let outer_end = u128::from(outer.base) + u128::from(outer.length);
    let inner_end = u128::from(inner.base) + u128::from(inner.length);
    u128::from(outer.base) < inner_end && u128::from(inner.base) < outer_end
}

/// Harness: boot-info region validity. Two symbolic regions (bases
/// from the four-value menu, lengths from the three-value menu,
/// fully symbolic kind bytes) and a fully symbolic entry point are
/// built into a handoff: the build succeeds exactly when the entry
/// is nonzero, both regions avoid base-plus-length overflow, both
/// kind bytes are classified, and the two usable regions do not
/// overlap; every rejection is exactly the first failing check in
/// the documented order; on success the entry, region count, region
/// records, usable count, and usable byte sum are exact.
// CEP:ID: CS-e05
// CEP:WHAT: Proves handoff acceptance is the exact iff of entry, overflow, classification, and disjoint-usable conditions, the reject classification is exactly the first failing check in the documented order, and the accepted accessors are exact.
// CEP:WHY: Discharges the firmware memory-map validation contract (design.md 2.1 all firmware structures validated, 2.2 memory-map handoff; CIV-REQ-001/012, threat model TM-1): no hostile region list can wrap the address domain, smuggle an unclassified tag, or double-count usable memory, and boot diagnostics see the exact first failure.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness.
// CEP:ASSUMES: Declared model bound: two regions from a four-base menu (zero, two pages, the domain top) and a three-length menu (empty, one page, two pages), fully symbolic kind bytes and entry; the region list is never empty by construction.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_boot_info_regions_valid; log at integration in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(25)]
fn proof_boot_info_regions_valid() {
    let blank = RawRegion {
        base: 0,
        length: 0,
        kind: 0,
    };
    let mut regions = [blank; H5_REGION_COUNT];
    let mut index = 0;
    while index < H5_REGION_COUNT {
        let base_slot: usize = kani::any();
        kani::assume(base_slot < H5_BASE_COUNT);
        let length_slot: usize = kani::any();
        kani::assume(length_slot < H5_LENGTH_COUNT);
        let kind: u8 = kani::any();
        regions[index] = RawRegion {
            base: H5_BASES[base_slot],
            length: H5_LENGTHS[length_slot],
            kind,
        };
        index += 1;
    }
    let entry: u64 = kani::any();

    let result = BootInfo::new(&regions, entry);

    let mut expected: Option<BootError> = None;
    if entry == 0 {
        expected = Some(BootError::ZeroEntry);
    }
    if expected.is_none() && h5_overflow(regions[0].base, regions[0].length) {
        expected = Some(BootError::RegionOverflow);
    }
    if expected.is_none() && crate::boot_info::RegionKind::from_tag(regions[0].kind).is_none() {
        expected = Some(BootError::UnknownRegionKind);
    }
    if expected.is_none() && h5_overflow(regions[1].base, regions[1].length) {
        expected = Some(BootError::RegionOverflow);
    }
    if expected.is_none() && crate::boot_info::RegionKind::from_tag(regions[1].kind).is_none() {
        expected = Some(BootError::UnknownRegionKind);
    }
    if expected.is_none()
        && h5_usable(regions[0].kind)
        && h5_usable(regions[1].kind)
        && h5_overlap(regions[0], regions[1])
    {
        expected = Some(BootError::RegionOverlap);
    }

    assert_eq!(
        result.is_ok(),
        expected.is_none(),
        "handoff acceptance is not the exact iff of its conditions"
    );
    if let Err(err) = result {
        assert_eq!(Some(err), expected, "reject classification is not exact");
    }
    if let Ok(info) = result {
        assert_eq!(info.entry(), entry, "accepted entry mismatch");
        assert_eq!(
            info.region_count(),
            H5_REGION_COUNT,
            "region count mismatch"
        );
        assert_eq!(info.region(0), Some(regions[0]), "region record mismatch");
        assert_eq!(info.region(1), Some(regions[1]), "region record mismatch");
        let usable: usize =
            h5_usable(regions[0].kind) as usize + h5_usable(regions[1].kind) as usize;
        assert_eq!(info.usable_count(), usable, "usable count mismatch");
        let mut bytes: u64 = 0;
        if h5_usable(regions[0].kind) {
            bytes = bytes.wrapping_add(regions[0].length);
        }
        if h5_usable(regions[1].kind) {
            bytes = bytes.wrapping_add(regions[1].length);
        }
        assert_eq!(info.usable_bytes(), bytes, "usable byte sum mismatch");
    }
}
