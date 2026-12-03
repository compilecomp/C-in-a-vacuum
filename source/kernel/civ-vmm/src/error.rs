// CEP:FILE: source/kernel/civ-vmm/src/error.rs
// CEP:WHAT: Error enum for the virtual memory manager covering every failure mode of its public API: address validation at both canonicality widths (48-bit and LA57 57-bit), flag validation, entry decoding, mapping conflicts, granularity conflicts, split and coalesce preconditions, arena accounting, TLB-ring capacity, the page-table pool exclusion, and the IOMMU second-level surface (device permission validation, DMA window registry capacity and absence, and device-ring invalidation capacity, ticket CEP-101).
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every mapping, permission, invalidation, promotion, demotion, device-page, and DMA-window failure nameable at call sites and in proofs, and keeps every untrusted input classifiable fail-closed (design.md 4.5, including the no-unauthorized-DMA-access obligation the device surface discharges).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 54 bytes (GranularityMismatch); no allocation.
// CEP:EVIDENCE: unit test test_vmm_error_display in source/kernel/civ-vmm/tests/vmm_tests.rs; the device surface refusals are exercised by tests/iommu/ (matrices MEM-c18 through MEM-c21).
// CEP:SECURITY: Error variants leak no address-space internals beyond the failing value's classification (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the virtual memory manager.

use core::fmt;

/// Every failure the virtual memory manager can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the virtual memory manager.
// CEP:WHY: One total error enum makes every mapping, permission, invalidation, device-page, and DMA-window failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 54 bytes); no allocation.
// CEP:EVIDENCE: unit test test_vmm_error_display in tests/vmm_tests.rs; the IOMMU variants in tests/iommu/ (MEM-c18 through MEM-c21).
// CEP:SECURITY: Variants leak no address-space internals beyond the failing value's classification (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum VmmError {
    /// Argument structurally invalid: backing not a whole number of 512-entry
    /// tables, empty arena backing, arena beyond the table-index ceiling, a
    /// drain buffer smaller than the pending event count, a table index
    /// outside the reserved/allocatable range, a device-space paging mode
    /// other than the 4-level IOMMU mode, or a zero-length or not whole
    /// number of pages DMA window length (ticket CEP-101).
    InvalidArgument,
    /// The virtual address is not canonical: bits 48 through 63 do not all
    /// equal bit 47 (the 4-level paging width).
    NonCanonical,
    /// The virtual address is not canonical in LA57 mode: bits 57 through 63
    /// do not all equal bit 56 (the 5-level paging width; ticket CEP-99).
    NonCanonical57,
    /// The virtual (or device) address is not aligned to the granularity the
    /// operation requires (4 KiB, 2 MiB, or 1 GiB; a DMA window base must
    /// also be 4 KiB aligned).
    Unaligned,
    /// The physical address is outside the encodable 12..=51 bit window, not
    /// aligned to the granularity the operation requires, or a DMA window
    /// whose extent cannot be represented (the base plus length overflows).
    InvalidAddress,
    /// The flag combination is refused: dirty without accessed (a state the
    /// MMU cannot produce), or a large-page flag supplied where the mapping
    /// granularity is structural.
    InvalidFlags,
    /// The entry carries flag bits outside the known set; the model refuses
    /// to decode or descend through it.
    ReservedFlags,
    /// A structurally impossible entry was encountered during a walk (a
    /// present-bit or page-size-bit placement this crate never produces);
    /// classified instead of descended through.
    InvalidEntry,
    /// Mapping over an occupied slot at the same granularity.
    DoubleMap,
    /// Mapping at a granularity that conflicts with existing mappings in the
    /// target range (a large leaf over occupied finer mappings, or a finer
    /// map under an existing leaf, across the 4 KiB, 2 MiB, and 1 GiB
    /// classes).
    Overlap,
    /// Unmap or protect requested at a granularity that does not match the
    /// covering leaf (unmap_4k under a 2 MiB leaf, unmap_2m over 4 KiB
    /// mappings, protect naming an interior page of a larger leaf, or a
    /// 1 GiB-level operation where a finer covering structure exists), or a
    /// device page operation naming an address a DMA window covers (the
    /// window is the coarser grant class, ticket CEP-101).
    GranularityMismatch,
    /// The coalesce precondition failed: the named range is not exactly 512
    /// mappings with identical flags and physically contiguous, properly
    /// aligned backing (ticket CEP-100). No partial coalesce occurs.
    NotCoalescible,
    /// The unmap, protect, split, coalesce, query, or translate target has
    /// no mapping; on the device surface this is the fail-closed refusal
    /// for a device address outside any granted mapping (design.md 4.5 no
    /// unauthorized DMA access, ticket CEP-101).
    NotMapped,
    /// The arena has no free table to allocate.
    ArenaExhausted,
    /// free_table named a table that is not currently allocated (double
    /// free) or cannot be released.
    TableNotAllocated,
    /// The physical address lies inside the arena's page-table pool span;
    /// mapping page-table frames as data pages would alias control
    /// structures.
    PaInPool,
    /// The TLB invalidation ring is full; the operation aborted before any
    /// mutation (fail-closed choice: invalidation is correctness-critical).
    TlbFull,
    /// The device permission combination is refused: a write-only grant (the
    /// entry encoding has no write-only permission, so honoring it would
    /// silently widen read access) or an empty grant (ticket CEP-101).
    InvalidDmaPermission,
    /// The device's DMA window registry is at capacity; the window grant
    /// aborted before any mutation (fail-closed choice: the registry is a
    /// fixed-size, allocation-free structure).
    DmaWindowTableFull,
    /// No DMA window is granted at the requested base (the revoke target is
    /// absent; a revoked mapping cannot be revoked again, design.md 5.4.3).
    DmaWindowAbsent,
    /// The device (IOTLB) invalidation ring is full; the device operation
    /// aborted before any mutation (fail-closed choice: device invalidation
    /// is correctness-critical, exactly like the CPU ring).
    IotlbFull,
}

impl fmt::Display for VmmError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable mapping failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 54 bytes (GranularityMismatch); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_vmm_error_display in source/kernel/civ-vmm/tests/vmm_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            VmmError::InvalidArgument => "invalid argument to virtual memory manager",
            VmmError::NonCanonical => "virtual address is not canonical",
            VmmError::NonCanonical57 => "virtual address is not 57-bit canonical for LA57",
            VmmError::Unaligned => "virtual address is not aligned for the operation",
            VmmError::InvalidAddress => "physical address is unencodable or misaligned",
            VmmError::InvalidFlags => "flag combination is refused",
            VmmError::ReservedFlags => "entry carries bits outside the known flag set",
            VmmError::InvalidEntry => "structurally impossible page-table entry",
            VmmError::DoubleMap => "page-table slot is already occupied",
            VmmError::Overlap => "mapping conflicts with existing mappings in the range",
            VmmError::GranularityMismatch => {
                "operation granularity does not match the covering leaf"
            }
            VmmError::NotMapped => "no mapping at the requested virtual address",
            VmmError::NotCoalescible => "range is not 512 identical contiguous mappings",
            VmmError::ArenaExhausted => "page-table arena has no free table",
            VmmError::TableNotAllocated => "table is not allocated for release",
            VmmError::PaInPool => "physical address lies inside the page-table pool",
            VmmError::TlbFull => "TLB invalidation ring is full",
            VmmError::InvalidDmaPermission => "device permission combination is refused",
            VmmError::DmaWindowTableFull => "device DMA window registry is full",
            VmmError::DmaWindowAbsent => "no DMA window granted at the requested base",
            VmmError::IotlbFull => "device IOTLB invalidation ring is full",
        };
        f.write_str(message)
    }
}

impl core::error::Error for VmmError {}
