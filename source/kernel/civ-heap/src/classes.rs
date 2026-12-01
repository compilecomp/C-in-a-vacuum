// CEP:FILE: source/kernel/civ-heap/src/classes.rs
// CEP:WHAT: SizeClassTable, the const/computed power-of-two size-class table: request size to class index (8..=2048, nine classes), class index to object size, with typed rejections for zero requests and requests above the largest class.
// CEP:WHY: design.md 4.3 requires a size-class allocator front end; routing every kernel allocation to the smallest power-of-two class that fits keeps per-class slab geometry static and the dispatch loop-free after the doubling scan, with no runtime table initialization (standards Law 1: no hidden dynamic-initialization cost).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: class_index_for_size returns HeapError::ZeroSizedRequest for a zero request and HeapError::RequestTooLarge above MAX_CLASS_SIZE (routing to the large-object allocator, ticket CEP-104); object_size_for_class returns HeapError::InvalidArgument for indices at or above CLASS_COUNT; no panic on any input.
// CEP:ASSUMES: Classes are the powers of two from 8 to 2048 bytes (nine classes, a documented constant); requests in bytes; the table is a unit type with associated constants and const functions, so there is no per-instance state and no runtime constructor.
// CEP:COST: class_index_for_size is O(log2(request) - 2), at most eight doubling steps for requests up to 2048, and O(1) on both rejection paths; object_size_for_class is O(1); all const-evaluable.
// CEP:EVIDENCE: unit test test_size_class_boundary_matrix in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b12 proves totality and the power-of-two classification over the symbolic request space.
// CEP:SECURITY: Request sizes are untrusted (threat model TM-2); both functions are total, and the RequestTooLarge classification names the integration point for the large-object allocator instead of silently clamping (standards 66.2 truncation rule).

//! Size-class table for slab routing.

use crate::error::HeapError;

/// The power-of-two size-class table (design.md 4.3 size-class allocator).
///
/// Nine classes: 8, 16, 32, 64, 128, 256, 512, 1024, and 2048 bytes
/// (`CLASS_COUNT` documents the exact count). The table is a stateless
/// unit type: every query is an associated const function, so there is no
/// runtime initialization and no per-instance data. Requests above
/// [`SizeClassTable::MAX_CLASS_SIZE`] are rejected with
/// [`HeapError::RequestTooLarge`] and must be routed to the large-object
/// allocator (design.md 4.3; integration tracked as ticket CEP-104).
// CEP:WHAT: The const size-class table mapping request sizes to power-of-two classes and back.
// CEP:WHY: design.md 4.3 requires the size-class front end; power-of-two classes make slab geometry static and the class-size check exact at both edges.
// CEP:STATUS: complete
// CEP:FAILURE: Typed rejections (ZeroSizedRequest, RequestTooLarge, InvalidArgument) per function contract; no panic on any input.
// CEP:ASSUMES: Class sizes are the powers of two 8..=2048; request units are bytes.
// CEP:COST: O(1) rejections; at most eight doubling steps otherwise; object_size_for_class O(1).
// CEP:EVIDENCE: unit test test_size_class_boundary_matrix; Kani harness MEM-b12.
// CEP:SECURITY: No silent clamping: oversized requests are typed errors naming the large-object route.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SizeClassTable;

impl SizeClassTable {
    /// Smallest class size in bytes (class index 0).
    pub const MIN_CLASS_SIZE: usize = 8;
    /// Largest class size in bytes (class index 8).
    pub const MAX_CLASS_SIZE: usize = 2048;
    /// Number of classes: 8, 16, 32, 64, 128, 256, 512, 1024, 2048.
    pub const CLASS_COUNT: u32 = 9;

    /// Maps a request size to the smallest class whose object size fits it.
    ///
    /// Errors: [`HeapError::ZeroSizedRequest`] when `request` is zero;
    /// [`HeapError::RequestTooLarge`] when `request` exceeds
    /// [`SizeClassTable::MAX_CLASS_SIZE`] (route to the large-object
    /// allocator, ticket CEP-104).
    // CEP:WHAT: Computes the smallest power-of-two class index covering a request size.
    // CEP:WHY: design.md 4.3 size-class routing; the doubling scan is exact at both class edges and const-evaluable, so the table needs no runtime state.
    // CEP:STATUS: complete
    // CEP:FAILURE: ZeroSizedRequest and RequestTooLarge rejections occur before the scan; no panic on any input; the scan cannot overflow because request <= MAX_CLASS_SIZE bounds the doublings.
    // CEP:ASSUMES: request is in bytes.
    // CEP:COST: O(1) on rejection paths; at most eight iterations otherwise (request <= 2048).
    // CEP:EVIDENCE: unit test test_size_class_boundary_matrix; Kani harness MEM-b12.
    // CEP:SECURITY: No clamping: each rejection is a typed error, and the class returned always covers the request exactly per the power-of-two invariant.
    // CEP:ID: MEM-a47
    pub const fn class_index_for_size(request: usize) -> Result<u32, HeapError> {
        if request == 0 {
            return Err(HeapError::ZeroSizedRequest);
        }
        if request > Self::MAX_CLASS_SIZE {
            return Err(HeapError::RequestTooLarge);
        }
        let mut size = Self::MIN_CLASS_SIZE;
        let mut index: u32 = 0;
        while size < request {
            size <<= 1;
            index += 1;
        }
        Ok(index)
    }

    /// Maps a class index to its object size in bytes.
    ///
    /// Errors: [`HeapError::InvalidArgument`] when `index` is at or above
    /// [`SizeClassTable::CLASS_COUNT`].
    // CEP:WHAT: Computes the power-of-two object size of a class index.
    // CEP:WHY: Slab construction per class needs the exact geometry; the shift is guarded by the CLASS_COUNT check so it cannot overflow.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for indices at or above CLASS_COUNT; no panic on any input; the shift is bounded by the guard.
    // CEP:ASSUMES: Class indices are zero-based, 0..CLASS_COUNT.
    // CEP:COST: O(1); one comparison and one shift.
    // CEP:EVIDENCE: unit test test_size_class_boundary_matrix; Kani harness MEM-b12.
    // CEP:SECURITY: The guard prevents unbounded shifts; the returned size is always a documented class size.
    // CEP:ID: MEM-a48
    pub const fn object_size_for_class(index: u32) -> Result<usize, HeapError> {
        if index >= Self::CLASS_COUNT {
            return Err(HeapError::InvalidArgument);
        }
        Ok(Self::MIN_CLASS_SIZE << index)
    }
}
