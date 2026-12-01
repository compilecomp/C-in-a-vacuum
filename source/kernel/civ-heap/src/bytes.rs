// CEP:FILE: source/kernel/civ-heap/src/bytes.rs
// CEP:WHAT: SlotBytes, the bounds-checked little-endian u64 reader and writer over a slot's byte range, plus a total byte fill; every operation is panic-free and returns typed errors on any offset or width violation.
// CEP:WHY: The slab stores its intrusive free-list links inside free-slot bytes (the civ-capability SlotEntry::next_free pattern moved into the object backing); safe slot read/write therefore needs one audited, total byte primitive instead of ad-hoc indexing at each call site (standards Law 3: no comment-only bounds invariants).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: read_u64_le and write_u64_le return HeapError::Overflow when offset + width exceeds the usize domain and HeapError::InvalidArgument when the window is out of bounds; fill is total over any slice; no operation panics on any input.
// CEP:ASSUMES: Endianness of the stored encoding is little-endian by contract (the link is internal state, read and written by this crate only); the host endianness does not matter because the byte loop composes the value explicitly.
// CEP:COST: O(1) per u64 read or write (eight byte moves plus bounds checks); fill is O(slice length).
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs (test_zero_poison_and_hook_semantics, test_stats_invariant_lcg_interleavings); Kani harnesses MEM-b07..MEM-b10 exercise the reader and writer on the free-list path.
// CEP:SECURITY: All offsets are untrusted (threat model TM-2); out-of-bounds access is refused with typed errors rather than panicking, so no slot-adjacent memory can be read or written through this type.

//! Bounds-checked slot-byte access.

use crate::error::HeapError;

/// Width of the u64 little-endian encoding in bytes.
const U64_BYTES: usize = 8;
/// Bits contributed by one byte of the little-endian encoding.
const BITS_PER_BYTE: usize = 8;

/// A mutable view over one slot's bytes with bounds-checked u64 access.
///
/// Wraps a caller- or slab-provided byte slice; every read and write is
/// validated against the slice length before any byte is touched. The type
/// owns no memory and never allocates.
// CEP:WHAT: A byte-slice view providing bounds-checked little-endian u64 reads and writes plus a total fill.
// CEP:WHY: The intrusive free-list link lives inside free-slot bytes and callers may structure their slot contents; one checked primitive keeps every byte-level access total and auditable.
// CEP:STATUS: complete
// CEP:FAILURE: Typed errors (Overflow, InvalidArgument) on out-of-bounds or domain-exceeding offsets; no panic on any input.
// CEP:ASSUMES: The encoding is little-endian by crate contract; the view borrows its bytes exclusively.
// CEP:COST: O(1) per u64 access; O(length) fill.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harnesses MEM-b07..MEM-b10.
// CEP:SECURITY: Bounds checks run before every access; slice-adjacent memory is unreachable through this type.
#[derive(Debug)]
pub struct SlotBytes<'a> {
    bytes: &'a mut [u8],
}

impl<'a> SlotBytes<'a> {
    /// Wraps a byte slice as a slot view.
    // CEP:WHAT: Constructs the slot-byte view over a mutable byte slice.
    // CEP:WHY: The view is a borrow, not a copy; construction is the single place the slice is captured so every later access goes through the checked methods.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over any slice, including the empty slice.
    // CEP:ASSUMES: The caller holds the slice exclusively for the view's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs.
    #[inline]
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    /// Reads a little-endian u64 at `offset`; total and panic-free.
    ///
    /// Errors: [`HeapError::Overflow`] when `offset + 8` exceeds the usize
    /// domain, [`HeapError::InvalidArgument`] when the eight-byte window
    /// crosses the end of the slice.
    // CEP:WHAT: Reads an eight-byte little-endian u64 at a validated offset.
    // CEP:WHY: Free-list link reads and slot field reads need one checked entry point; the explicit byte loop keeps the encoding endian-independent and panic-free.
    // CEP:STATUS: complete
    // CEP:FAILURE: Typed errors for domain and bounds violations; no panic on any input.
    // CEP:ASSUMES: The stored encoding is little-endian (crate contract).
    // CEP:COST: O(1); eight byte loads, eight shifts, seven ORs.
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b07 (free-list link reads on the alloc path).
    // CEP:SECURITY: The offset is untrusted; the window is bounds-checked before any byte is read.
    // CEP:ID: MEM-a49
    pub fn read_u64_le(&self, offset: usize) -> Result<u64, HeapError> {
        let end = match offset.checked_add(U64_BYTES) {
            Some(end) => end,
            None => return Err(HeapError::Overflow),
        };
        let window = match self.bytes.get(offset..end) {
            Some(window) => window,
            None => return Err(HeapError::InvalidArgument),
        };
        let mut value: u64 = 0;
        let mut index = 0;
        while index < U64_BYTES {
            let byte = window[index] as u64;
            value |= byte << (index * BITS_PER_BYTE);
            index += 1;
        }
        Ok(value)
    }

    /// Writes a little-endian u64 at `offset`; total and panic-free.
    ///
    /// Errors: [`HeapError::Overflow`] when `offset + 8` exceeds the usize
    /// domain, [`HeapError::InvalidArgument`] when the eight-byte window
    /// crosses the end of the slice.
    // CEP:WHAT: Writes an eight-byte little-endian u64 at a validated offset.
    // CEP:WHY: Free-list link writes and slot field writes need one checked entry point; the explicit byte loop keeps the encoding endian-independent and panic-free.
    // CEP:STATUS: complete
    // CEP:FAILURE: Typed errors for domain and bounds violations; no partial write occurs because the bounds check precedes the loop.
    // CEP:ASSUMES: The stored encoding is little-endian (crate contract).
    // CEP:COST: O(1); eight shifts and eight byte stores.
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b10 (link writes on the free path stay inside the slot).
    // CEP:SECURITY: The offset is untrusted; the window is bounds-checked before any byte is written.
    // CEP:ID: MEM-a50
    pub fn write_u64_le(&mut self, offset: usize, value: u64) -> Result<(), HeapError> {
        let end = match offset.checked_add(U64_BYTES) {
            Some(end) => end,
            None => return Err(HeapError::Overflow),
        };
        let window = match self.bytes.get_mut(offset..end) {
            Some(window) => window,
            None => return Err(HeapError::InvalidArgument),
        };
        let mut index = 0;
        while index < U64_BYTES {
            window[index] = (value >> (index * BITS_PER_BYTE)) as u8;
            index += 1;
        }
        Ok(())
    }

    /// Fills every byte of the view with `byte`; total over any slice.
    // CEP:WHAT: Fills the whole view with one byte value.
    // CEP:WHY: Zero-on-alloc clearing and poison-on-free filling share one total loop; the explicit index loop keeps the write bound visible to the Kani write-bounds harness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over any slice length, including zero.
    // CEP:ASSUMES: none.
    // CEP:COST: O(slice length); one store per byte.
    // CEP:EVIDENCE: unit test test_zero_poison_and_hook_semantics; Kani harness MEM-b10.
    #[inline]
    pub fn fill(&mut self, byte: u8) {
        let mut index = 0;
        while index < self.bytes.len() {
            self.bytes[index] = byte;
            index += 1;
        }
    }
}
