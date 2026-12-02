// CEP:FILE: source/kernel/civ-boot/src/boot_info.rs
// CEP:WHAT: The boot information handoff: the firmware memory-region record with its classification tags (usable, reserved, kernel, cmdline, acpi-reclaim), and the validated BootInfo view built from caller firmware data (non-empty region list, per-region base-plus-length no-overflow, classified kind tags, pairwise disjoint usable regions, nonzero entry point).
// CEP:WHY: design.md 2.2 (firmware memory-map reader, memory-map handoff, boot information structure) requires every firmware-provided structure to be validated before use; a borrowed validated view gives kernel initialization one proof-backed handoff instead of raw firmware regions, and the disjoint-usable rule is what keeps the physical allocator from double-counting free memory (CIV-REQ-001/002, standards Law 6, threat model TM-1 firmware input).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: BootInfo::new fails closed with EmptyMemoryMap, ZeroEntry, RegionOverflow, UnknownRegionKind, or RegionOverlap and builds nothing; the view itself is read-only with total accessors.
// CEP:ASSUMES: The region list is caller-provided firmware data (the real UEFI memory-map read is ticket CEP-123); kinds arrive as raw tag bytes and only the five classified tags are accepted; overlap is rejected between usable regions only (reserved, kernel, cmdline, and acpi-reclaim regions may legitimately cover usable or each other); the entry point is the loader's validated nonzero entry.
// CEP:COST: O(r^2) usable-overlap comparisons over the region count (disclosed: a sort-then-sweep alternative removes the quadratic term and is an optimization opportunity outside this increment's allocated ticket range); accessors are O(1) or O(r); no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-boot/tests/boot_tests.rs (test_boot_info_rejects_empty_entry_overflow_kind_and_usable_overlap, test_boot_info_accepts_classified_disjoint_regions); Kani harness proof_boot_info_regions_valid in source/kernel/civ-boot/src/proofs.rs.
// CEP:SECURITY: The region list is untrusted firmware input (threat model TM-1): every base-plus-length is overflow-checked, every tag is classified, and the disjoint-usable invariant is proven before the kernel treats any region as free memory; the view leaks nothing beyond the caller's own data (design.md CIV-REQ-009, CIV-REQ-012).

//! Validated boot information and the firmware memory-map handoff.

use crate::error::BootError;

/// Firmware tag of a usable (free) region.
pub const REGION_TAG_USABLE: u8 = 1;
/// Firmware tag of a reserved region.
pub const REGION_TAG_RESERVED: u8 = 2;
/// Firmware tag of the loaded kernel region.
pub const REGION_TAG_KERNEL: u8 = 3;
/// Firmware tag of the kernel command-line region.
pub const REGION_TAG_CMDLINE: u8 = 4;
/// Firmware tag of an ACPI-table reclaim region.
pub const REGION_TAG_ACPI_RECLAIM: u8 = 5;

/// The classified kind of one memory region.
// CEP:WHAT: The memory-region classification enum.
// CEP:WHY: design.md 2.2 memory-map handoff names exactly the five region classes; a closed enum (not raw tags) is the type the physical allocator and kernel init consume, so unclassified bytes cannot reach them (CIV-REQ-003).
// CEP:STATUS: complete
// CEP:FAILURE: from_tag returns None for unclassified bytes; the enum itself has no failure paths.
// CEP:ASSUMES: The tag set is closed at the five classified values; new kinds require a registry update (design.md 0.3).
// CEP:COST: O(1) classification; Copy type with no drop glue.
// CEP:EVIDENCE: classification assertions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
// CEP:SECURITY: The classification is the gate that decides which firmware bytes may become free memory (threat model TM-1; design.md CIV-REQ-003).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RegionKind {
    /// Memory the physical allocator may hand out.
    Usable,
    /// Memory the kernel must not touch.
    Reserved,
    /// Memory holding the loaded kernel image.
    Kernel,
    /// Memory holding the kernel command line.
    Cmdline,
    /// ACPI tables, reclaimable after the table extraction.
    AcpiReclaim,
}

impl RegionKind {
    /// Classifies one raw firmware tag byte.
    ///
    /// Returns None for every byte outside the five classified
    /// tags.
    // CEP:WHAT: Maps a raw firmware tag byte to its region kind, failing closed with None outside the classified set.
    // CEP:WHY: The handoff consumes raw firmware bytes (threat model TM-1); a total classifier with a None arm keeps unclassified tags on a rejection path instead of being silently coerced into a usable region (CIV-REQ-002/003).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for unclassified bytes; never panics.
    // CEP:ASSUMES: Tags are single firmware bytes; the classified set is the five constants.
    // CEP:COST: O(1); one match dispatch; const-evaluable.
    // CEP:EVIDENCE: classification assertions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
    // CEP:SECURITY: The Usable arm is reachable only through the classified tag; a hostile tag byte cannot mint free memory.
    #[inline]
    pub const fn from_tag(tag: u8) -> Option<RegionKind> {
        match tag {
            REGION_TAG_USABLE => Some(RegionKind::Usable),
            REGION_TAG_RESERVED => Some(RegionKind::Reserved),
            REGION_TAG_KERNEL => Some(RegionKind::Kernel),
            REGION_TAG_CMDLINE => Some(RegionKind::Cmdline),
            REGION_TAG_ACPI_RECLAIM => Some(RegionKind::AcpiReclaim),
            _ => None,
        }
    }

    /// The firmware tag byte of this kind.
    // CEP:WHAT: Returns the region kind's firmware tag byte.
    // CEP:WHY: Serialization back to the wire form (handoff logs, the recovery path) needs the inverse mapping single-sourced with from_tag.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed kind set.
    // CEP:ASSUMES: The kind came from the closed enum.
    // CEP:COST: O(1); one match dispatch; const-evaluable.
    // CEP:EVIDENCE: tag round-trip assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn tag(self) -> u8 {
        match self {
            RegionKind::Usable => REGION_TAG_USABLE,
            RegionKind::Reserved => REGION_TAG_RESERVED,
            RegionKind::Kernel => REGION_TAG_KERNEL,
            RegionKind::Cmdline => REGION_TAG_CMDLINE,
            RegionKind::AcpiReclaim => REGION_TAG_ACPI_RECLAIM,
        }
    }
}

/// One firmware memory region as handed to the boot model.
// CEP:WHAT: The raw firmware memory-region record (base, length, kind tag).
// CEP:WHY: design.md 2.2 firmware memory-map reader delivers regions as raw data; a plain public-fields Copy record is the untrusted input shape, with BootInfo::new as the validation boundary (CIV-REQ-012, threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths (BootInfo::new is the failure boundary).
// CEP:ASSUMES: Fields are untrusted until the handoff validates them; length zero is a valid empty region.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: region round-trips in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
// CEP:SECURITY: Public fields are deliberate: the record is firmware input data, validated only at the handoff boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RawRegion {
    /// Physical base address of the region.
    pub base: u64,
    /// Region length in bytes.
    pub length: u64,
    /// Raw firmware kind tag.
    pub kind: u8,
}

/// Decides whether two usable regions' half-open ranges intersect;
/// empty regions (length zero) never intersect.
// CEP:WHAT: Range-intersection predicate for two memory regions.
// CEP:WHY: The handoff's disjoint-usable law is exactly this predicate over every usable pair; u128 arithmetic keeps it total at the u64 boundary (CIV-REQ-001: overlapping usable regions would double-count free memory).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over all region pairs.
// CEP:ASSUMES: Half-open [base, base + length) ranges; the caller pre-validated base-plus-length (no overflow).
// CEP:COST: O(1); two u128 additions and at most four comparisons.
// CEP:EVIDENCE: overlap assertions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
// CEP:SECURITY: Pure function of its arguments (design.md CIV-REQ-009).
fn regions_intersect(outer: &RawRegion, inner: &RawRegion) -> bool {
    if outer.length == 0 || inner.length == 0 {
        return false;
    }
    let outer_end = u128::from(outer.base) + u128::from(outer.length);
    let inner_end = u128::from(inner.base) + u128::from(inner.length);
    u128::from(outer.base) < inner_end && u128::from(inner.base) < outer_end
}

/// The validated boot information handoff.
///
/// A BootInfo exists only for a region list that passed every
/// check and a nonzero entry point: at least one region, every
/// region's `base + length` representable, every kind tag
/// classified, no two usable regions overlapping, and the entry
/// point nonzero.
// CEP:WHAT: The validated boot-info view over the caller's firmware region list.
// CEP:WHY: design.md 2.2 memory-map handoff and boot information structure are the kernel's first memory authority; a borrowed immutable validated view hands the physical allocator and kernel init exactly the regions that survived validation, with zero copying and no post-validation mutation (CIV-REQ-002/003).
// CEP:STATUS: complete
// CEP:FAILURE: new fails closed with the typed boot-info errors and builds nothing; the view has no failure paths.
// CEP:ASSUMES: The borrowed region slice is immutable for the view's lifetime (borrow-checked); the real firmware source of the regions is ticket CEP-123.
// CEP:COST: O(r^2) build validation (disclosed pairwise usable scan); O(1) region_count; O(r) region, kind, and usable queries; no allocation.
// CEP:EVIDENCE: validation matrix in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
// CEP:SECURITY: The disjoint-usable invariant is the anti-double-count gate for free memory (threat model TM-1; design.md CIV-REQ-003): no firmware-crafted region list can make the allocator see the same bytes as free twice.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BootInfo<'a> {
    regions: &'a [RawRegion],
    entry: u64,
}

impl<'a> BootInfo<'a> {
    /// Validates the firmware region list and entry point.
    ///
    /// Checked in order: the list is non-empty; the entry point is
    /// nonzero; each region in order has a representable
    /// `base + length` and a classified kind tag; then no two
    /// usable regions overlap. The first failing check's error is
    /// returned and nothing is built.
    // CEP:ID: CS-d07
    // CEP:WHAT: Validates the firmware memory map (non-empty, per-region overflow and classification in list order, pairwise disjoint usable regions) and the nonzero entry, failing closed with the exact first-failing error.
    // CEP:WHY: design.md 2.1 requires every firmware-provided structure validated before use, and design.md 2.2 hands the memory map to kernel initialization; the ordered exact-failure contract keeps boot diagnostics deterministic and lets Kani prove the accepted iff condition and the exact reject classification over symbolic region lists (CIV-REQ-001/012, standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns EmptyMemoryMap, ZeroEntry, RegionOverflow, UnknownRegionKind, or RegionOverlap with nothing built; never panics (base-plus-length uses checked arithmetic, the pair scan is bounded by the list length).
    // CEP:ASSUMES: Regions are untrusted firmware input (threat model TM-1); usable regions must be pairwise disjoint while non-usable regions may overlap anything (documented semantic: reserved, kernel, cmdline, and acpi-reclaim classifications describe attributes, not exclusivity).
    // CEP:COST: O(r) structural checks plus O(r^2) usable-pair comparisons; no allocation, no writes to caller memory.
    // CEP:EVIDENCE: test_boot_info_rejects_empty_entry_overflow_kind_and_usable_overlap and test_boot_info_accepts_classified_disjoint_regions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid (symbolic regions, full iff and exact-classification oracle).
    // CEP:SECURITY: The overflow and classification checks bound what firmware-controlled numbers may claim (no region may wrap the address domain into a small overlap; no unclassified tag may reach the allocator), and the disjoint-usable scan preserves the free-memory accounting invariant.
    pub fn new(regions: &'a [RawRegion], entry: u64) -> Result<BootInfo<'a>, BootError> {
        if regions.is_empty() {
            return Err(BootError::EmptyMemoryMap);
        }
        if entry == 0 {
            return Err(BootError::ZeroEntry);
        }
        for region in regions {
            if region.base.checked_add(region.length).is_none() {
                return Err(BootError::RegionOverflow);
            }
            if RegionKind::from_tag(region.kind).is_none() {
                return Err(BootError::UnknownRegionKind);
            }
        }
        let mut outer = 0;
        while outer < regions.len() {
            let mut inner = 0;
            while inner < outer {
                let both_usable = RegionKind::from_tag(regions[outer].kind)
                    == Some(RegionKind::Usable)
                    && RegionKind::from_tag(regions[inner].kind) == Some(RegionKind::Usable);
                if both_usable && regions_intersect(&regions[outer], &regions[inner]) {
                    return Err(BootError::RegionOverlap);
                }
                inner += 1;
            }
            outer += 1;
        }
        Ok(BootInfo { regions, entry })
    }

    /// The validated nonzero kernel entry point.
    // CEP:WHAT: Returns the handoff's entry point.
    // CEP:WHY: The kernel's first instruction pointer comes from the validated loader result; one accessor keeps the entry single-sourced across the handoff.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: entry assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// The number of regions in the handoff.
    // CEP:WHAT: Returns the handoff's region count.
    // CEP:WHY: The physical allocator sizes its region walk from the handoff's own count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn region_count(&self) -> usize {
        self.regions.len()
    }

    /// The region at `index`, in firmware order.
    // CEP:WHAT: Returns one firmware region by order index.
    // CEP:WHY: Deterministic walks over the validated map need a fail-closed Copy accessor instead of caller-side indexing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for out-of-range indices (no panic).
    // CEP:ASSUMES: The region slice is immutable for the view's lifetime (borrow-checked).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: region round-trip assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn region(&self, index: usize) -> Option<RawRegion> {
        if index < self.regions.len() {
            Some(self.regions[index])
        } else {
            None
        }
    }

    /// The classified kind of the region at `index`.
    ///
    /// None only for an out-of-range index: every stored tag was
    /// classified at construction, so the tag-classification None
    /// is unreachable here by the validation invariant.
    // CEP:WHAT: Returns the classified kind of one region by order index.
    // CEP:WHY: Consumers walk kinds without re-implementing the tag mapping; the documented unreachable classification arm keeps the accessor total without a fallback value (standards Law 2: no silent assumption, the residual is declared).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for out-of-range indices only.
    // CEP:ASSUMES: The view was produced by a successful new (every stored tag is classified).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: kind assertions in tests/boot_tests.rs.
    #[inline]
    pub fn region_kind(&self, index: usize) -> Option<RegionKind> {
        let region = self.region(index)?;
        RegionKind::from_tag(region.kind)
    }

    /// The number of usable regions in the handoff.
    // CEP:WHAT: Counts the usable regions.
    // CEP:WHY: The allocator's free-region walk and the boot log's memory summary both derive from one count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every validated view.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(r).
    // CEP:EVIDENCE: usable-count assertions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
    pub fn usable_count(&self) -> usize {
        let mut count = 0;
        let mut index = 0;
        while index < self.regions.len() {
            if self.region_kind(index) == Some(RegionKind::Usable) {
                count += 1;
            }
            index += 1;
        }
        count
    }

    /// The total usable bytes in the handoff.
    ///
    /// The usable regions of a validated view are pairwise disjoint
    /// and each end is representable, so their total length is
    /// bounded below the u64 wrap point; the wrapping accumulation
    /// is total by construction and the wrap is documented as
    /// unreachable, not silently assumed.
    // CEP:WHAT: Sums the usable regions' lengths.
    // CEP:WHY: The free-memory budget every subsystem reads at boot must be exactly the disjoint usable total; one summed accessor keeps the budget and the validation invariant in one place (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every validated view (disjointness bounds the sum).
    // CEP:ASSUMES: The view was produced by a successful new; empty regions contribute zero bytes.
    // CEP:COST: O(r).
    // CEP:EVIDENCE: usable-sum assertions in tests/boot_tests.rs; Kani harness proof_boot_info_regions_valid.
    pub fn usable_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        let mut index = 0;
        while index < self.regions.len() {
            if self.region_kind(index) == Some(RegionKind::Usable) {
                total = total.wrapping_add(self.regions[index].length);
            }
            index += 1;
        }
        total
    }
}
