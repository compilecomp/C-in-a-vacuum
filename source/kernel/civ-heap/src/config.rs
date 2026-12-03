// CEP:FILE: source/kernel/civ-heap/src/config.rs
// CEP:WHAT: Slab configuration and its fail-closed validation: object size must be an 8-byte-aligned multiple in 8..=2048 (covering every SizeClassTable class size so the per-class front end, ticket CEP-106, can build one slab per class), capacity must be nonzero and at most the u32 handle-encoding ceiling, and the two security modes (zero-on-alloc, poison-on-free) are carried as explicit flags.
// CEP:WHY: design.md 4.3 requires the slab allocator to be configured per size class; every structural constraint is enforced once, at construction, so all later slab operations rely on a proven-valid configuration (standards Law 2 and Law 7: alignment and range assumptions become named constants plus runtime checks, not silent beliefs).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Returns HeapError::InvalidArgument for every structural violation (misaligned size, size zero, size below or above the range, capacity zero, capacity above the slot-index ceiling); no panic on any input; validation performs no writes.
// CEP:ASSUMES: Object sizes are usize; the u32 slot-index ceiling (u32::MAX) exists because SlotHandle packs the slot index into 32 bits, mirroring the capability table's handle-encoding ceiling (standards 66.2 truncation rule).
// CEP:COST: O(1) validation; five comparisons, no allocation, const-evaluable.
// CEP:EVIDENCE: unit test test_config_validation_matrix in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b11 proves construction fail-closed over symbolic configurations within the declared bound.
// CEP:SECURITY: Configuration values are untrusted caller input (threat model TM-2); the alignment and range checks prevent forged layouts that would misalign the intrusive free-list links or overflow the handle encoding. The 8..=2048 range equals the size-class table's class-size range (8..=2048) so per-class slab geometry is total over the table (ticket CEP-106).

//! Slab configuration.

use crate::error::HeapError;

/// Validated configuration for one slab.
///
/// Constructed only through [`SlabConfig::new`], which validates every
/// field; the fields are private, so no partially validated configuration
/// can exist (the fail-closed constructor is the single gate). A
/// [`SlabConfig`] is plain `Copy` data: no allocation, no drop glue.
// CEP:WHAT: The validated slab configuration value: object size, capacity, and the zero-on-alloc and poison-on-free security flags.
// CEP:WHY: One plain-data value carries every slab parameter through a single validated constructor, keeping the configuration contract inspectable and the security modes explicit per design.md 1.3 (zero-on-allocation, memory poisoning).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Field values satisfy the documented ranges; enforced by the private fields plus the single validating constructor.
// CEP:COST: Copy type; O(1) field access; no drop glue.
// CEP:EVIDENCE: unit test test_config_validation_matrix; Kani harness MEM-b11.
// CEP:SECURITY: Private fields prevent construction of a forged configuration outside the validated ranges.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlabConfig {
    object_size: usize,
    capacity: usize,
    zero_on_alloc: bool,
    poison_on_free: bool,
}

impl SlabConfig {
    /// Smallest supported object size in bytes: the smallest size class
    /// (the intrusive free-list link occupies exactly the first eight
    /// bytes, so an eight-byte slot stores its link with no slack).
    pub const MIN_OBJECT_SIZE: usize = 8;
    /// Largest supported object size in bytes: the largest size class.
    pub const MAX_OBJECT_SIZE: usize = 2048;
    /// Required object-size alignment in bytes; also the width of the
    /// intrusive free-list link's little-endian encoding headroom check.
    pub const ALIGNMENT: usize = 8;
    /// Capacity ceiling: slot indices pack into the low 32 bits of a
    /// [`crate::SlotHandle`].
    pub const SLOT_INDEX_LIMIT: usize = u32::MAX as usize;

    /// Validates the configuration and returns it, or a typed error.
    ///
    /// Rejections: object size zero or not a multiple of
    /// [`SlabConfig::ALIGNMENT`]; object size below
    /// [`SlabConfig::MIN_OBJECT_SIZE`] or above
    /// [`SlabConfig::MAX_OBJECT_SIZE`]; capacity zero; capacity above
    /// [`SlabConfig::SLOT_INDEX_LIMIT`]. Every rejection leaves no state
    /// behind (the value is returned only on success).
    // CEP:WHAT: Constructs a validated slab configuration, rejecting every structural violation with a typed error.
    // CEP:WHY: All structural validation happens once here so slab operations rely on a proven-valid configuration; the const constructor makes the fail-closed gate available at compile time for static slab layouts.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns HeapError::InvalidArgument for every violation listed in the contract; no panic on any input, including absurd usize values (validation is comparisons only; the product of the two fields is never computed here).
    // CEP:ASSUMES: none; both arguments are untrusted.
    // CEP:COST: O(1); five comparisons, const-evaluable.
    // CEP:EVIDENCE: unit test test_config_validation_matrix; Kani harness MEM-b11.
    // CEP:SECURITY: The alignment and range checks close the forged-layout paths: a misaligned size would place free-list links at unaligned offsets, and an oversized capacity would truncate slot indices in handle packing (standards 66.2).
    // CEP:ID: MEM-a41
    pub const fn new(
        object_size: usize,
        capacity: usize,
        zero_on_alloc: bool,
        poison_on_free: bool,
    ) -> Result<Self, HeapError> {
        let candidate = Self {
            object_size,
            capacity,
            zero_on_alloc,
            poison_on_free,
        };
        match candidate.check() {
            Ok(()) => Ok(candidate),
            Err(err) => Err(err),
        }
    }

    /// Re-runs the structural validation (crate gate for [`crate::Slab::new`]).
    // CEP:WHAT: Validates an existing configuration value field by field.
    // CEP:WHY: Slab construction re-validates the configuration as retained defense (standards 23.7) even though the private fields and single constructor already enforce the invariant; the O(1) cost is five comparisons.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns HeapError::InvalidArgument on any violation; no writes.
    // CEP:ASSUMES: The value may have originated from any caller context; nothing is trusted.
    // CEP:COST: O(1); five comparisons.
    // CEP:EVIDENCE: unit test test_config_validation_matrix; Kani harness MEM-b11.
    pub(crate) const fn check(&self) -> Result<(), HeapError> {
        if !self.object_size.is_multiple_of(Self::ALIGNMENT) {
            return Err(HeapError::InvalidArgument);
        }
        if self.object_size < Self::MIN_OBJECT_SIZE {
            return Err(HeapError::InvalidArgument);
        }
        if self.object_size > Self::MAX_OBJECT_SIZE {
            return Err(HeapError::InvalidArgument);
        }
        if self.capacity == 0 {
            return Err(HeapError::InvalidArgument);
        }
        if self.capacity > Self::SLOT_INDEX_LIMIT {
            return Err(HeapError::InvalidArgument);
        }
        Ok(())
    }

    /// Object size in bytes; multiple of [`SlabConfig::ALIGNMENT`], in
    /// `8..=2048` (the size-class table's class-size range).
    // CEP:WHAT: Returns the configured object size.
    // CEP:WHY: Callers need the slot stride to interpret slot bytes; deriving it from the validated value keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the validated domain.
    // CEP:ASSUMES: The value was validated at construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_config_validation_matrix.
    #[inline]
    pub const fn object_size(&self) -> usize {
        self.object_size
    }

    /// Slot capacity; nonzero, at most [`SlabConfig::SLOT_INDEX_LIMIT`].
    // CEP:WHAT: Returns the configured slot capacity.
    // CEP:WHY: Exhaustion and accounting checks need the capacity; deriving it from the validated value keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the validated domain.
    // CEP:ASSUMES: The value was validated at construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_config_validation_matrix.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Zero-on-alloc flag: slots are cleared before the caller receives them.
    // CEP:WHAT: Returns the zero-on-alloc security flag.
    // CEP:WHY: design.md 1.3 lists zero-on-allocation as a memory-reclamation control; the flag must be observable so tests and callers can pin the mode.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_zero_poison_and_hook_semantics.
    #[inline]
    pub const fn zero_on_alloc(&self) -> bool {
        self.zero_on_alloc
    }

    /// Poison-on-free flag: freed slots are filled with
    /// [`crate::POISON_BYTE`] before returning to the free list.
    // CEP:WHAT: Returns the poison-on-free security flag.
    // CEP:WHY: design.md 1.3 lists memory poisoning as a debug control; the flag must be observable so the debug contract (not a security guarantee) stays pinned in tests.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_zero_poison_and_hook_semantics.
    #[inline]
    pub const fn poison_on_free(&self) -> bool {
        self.poison_on_free
    }
}
