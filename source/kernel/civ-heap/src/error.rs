// CEP:FILE: source/kernel/civ-heap/src/error.rs
// CEP:WHAT: Error enum for the kernel heap covering every failure mode of its public API: structural config rejection, backing and metadata length mismatch, checked-arithmetic overflow, slab exhaustion, and the three fail-closed free classifications (out-of-range index, non-live slot, stale generation), plus the two size-class request rejections, the large-object registry refusals (below-threshold request, exhausted frame backing, full region registry), the typed slot type mismatch, and the front-end class rejections (class outside the table, class without a slab).
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every failure point of the slab allocator, the size-class table, the large-object registry (ticket CEP-104), the typed constructor and destructor surface (ticket CEP-105), and the per-class cache front end (ticket CEP-106) nameable at call sites, in tests, and in the Kani harnesses that classify the full handle and request spaces.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), message length bounded per variant, no allocation.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/ (test_config_validation_matrix in heap_tests.rs; the large-object, typed-slot, and front-end matrices in their own files); Kani harnesses MEM-b09, MEM-b12, and MEM-b34..MEM-b39 classify the error paths over symbolic inputs.
// CEP:SECURITY: Error variants leak no addresses, layout offsets, or backing-store contents (design.md CIV-REQ-009 information disclosure); messages are fixed strings.

//! Failure modes of the kernel heap.

use core::fmt;

/// Every failure the kernel heap can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). The three free classifications
/// ([`HeapError::InvalidSlot`], [`HeapError::SlotNotLive`],
/// [`HeapError::StaleHandle`]) mirror the capability-table taxonomy so the
/// double-free and use-after-free obligations of design.md 4.5 have one
/// shared vocabulary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HeapError {
    /// No free slot remains in the slab; the request did not mutate state.
    Exhausted,
    /// Structurally invalid configuration: object size zero, misaligned,
    /// outside the supported range, or a capacity of zero.
    InvalidArgument,
    /// Backing or metadata slice length does not equal the length the
    /// configuration requires, exactly.
    BackingMismatch,
    /// Checked arithmetic exceeded the usize domain (32-bit-host shaping or
    /// defensive paths that are unreachable on 64-bit hosts within the
    /// configuration ceilings).
    Overflow,
    /// Handle slot index is outside the slab capacity.
    InvalidSlot,
    /// Free or access target is not a live allocation: never allocated in
    /// this slab or already freed (double free).
    SlotNotLive,
    /// Handle generation does not match the slot's current generation
    /// (stale handle after slot reuse).
    StaleHandle,
    /// Request exceeds the largest size class; the caller must route it to
    /// the large-object allocator (design.md 4.3, ticket CEP-104).
    RequestTooLarge,
    /// Request size is zero; a zero-byte allocation has no slot identity.
    ZeroSizedRequest,
    /// Request fits inside the size-class table; the large-object registry
    /// (design.md 4.3, ticket CEP-104) refuses it so classable requests
    /// route to the per-class slabs instead of consuming whole frames.
    RequestTooSmall,
    /// Large-object backing has no free frame run of the required size
    /// (arena exhausted or externally fragmented into runs too small).
    LargeBackingExhausted,
    /// Large-object region registry has no free entry to record a split
    /// remainder (ticket CEP-104 registry-capacity refusal).
    LargeRegistryFull,
    /// Typed slot operation names the wrong object type: the slot's stamped
    /// type tag does not match the registered finalize type (ticket
    /// CEP-105), or the slot was allocated untyped.
    TypeMismatch,
    /// Front-end ticket names a class index at or above the size-class
    /// table's class count (ticket CEP-106).
    InvalidClass,
}

impl fmt::Display for HeapError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable failures without heap formatting machinery (standards 25.3.1); fixed strings keep the cost bounded and deterministic, and the large-object routing note on RequestTooLarge is operator guidance, not a fallback.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); no allocation, no locks.
    // CEP:EVIDENCE: classification matrix in source/kernel/civ-heap/tests/heap_tests.rs (test_config_validation_matrix, test_free_refuses_forged_and_stale_handles, test_size_class_boundary_matrix).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            HeapError::Exhausted => "slab has no free slot",
            HeapError::InvalidArgument => "invalid slab configuration",
            HeapError::BackingMismatch => "backing or metadata length mismatch",
            HeapError::Overflow => "arithmetic overflow in slab computation",
            HeapError::InvalidSlot => "handle slot index outside the slab",
            HeapError::SlotNotLive => "slot is not live (double free or never allocated)",
            HeapError::StaleHandle => "handle generation is stale",
            HeapError::RequestTooLarge => {
                "request exceeds the largest size class; route to the large-object allocator"
            }
            HeapError::ZeroSizedRequest => "zero-sized request",
            HeapError::RequestTooSmall => {
                "request fits the size-class table; route to the per-class slabs"
            }
            HeapError::LargeBackingExhausted => {
                "large-object backing has no free frame run of the required size"
            }
            HeapError::LargeRegistryFull => "large-object region registry has no free entry",
            HeapError::TypeMismatch => "typed slot operation names the wrong object type",
            HeapError::InvalidClass => "class index outside the size-class table",
        };
        f.write_str(message)
    }
}

impl core::error::Error for HeapError {}
