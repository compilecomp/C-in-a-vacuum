// CEP:FILE: source/kernel/civ-boot/src/error.rs
// CEP:WHAT: Error enum for the bootloader model covering every failure mode of its public API: ELF64 header identity and bounds, program-header type and geometry, segment destination fit and overlap, relocation alignment and containment, page-plan canonicality, alignment, overlap, and write-execute discipline, and boot-info region structure.
// CEP:WHY: Standards Law 6 (no unbounded failure) requires explicit, bounded failure behavior; one total error enum makes every ELF, segment, relocation, page-plan, and memory-map rejection nameable at call sites and in proofs instead of a panic or a silent partial load (design.md 2.2 boot error handler, 0.3 failure behavior).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants and the variant set is closed (new failure modes require a new variant plus a registry update per the design.md 0.3 completeness rule).
// CEP:COST: O(1) construction; Display is O(message length), longest message 48 bytes (SegmentNotInBuffer); no allocation.
// CEP:EVIDENCE: display table assertions in test_taxonomy_display_pins_every_variant in source/kernel/civ-boot/tests/boot_tests.rs; every arm's reachability is pinned by the adversarial matrix in the same file.
// CEP:SECURITY: Error variants leak no image or memory-map internals; messages are fixed strings (design.md CIV-REQ-009), and rejection is the fail-closed answer to untrusted firmware and caller input (threat model TM-1, TM-2).

//! Failure modes of the bootloader model.

use core::fmt;

/// Every failure the bootloader model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the bootloader model.
// CEP:WHY: One total error enum makes every ELF, segment, relocation, page-plan, and memory-map failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 48 bytes); no allocation.
// CEP:EVIDENCE: display table assertions in tests/boot_tests.rs.
// CEP:SECURITY: Variants leak no image or memory-map internals beyond the failing check itself (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BootError {
    /// The image is shorter than the fixed ELF64 header.
    HeaderOutOfBounds,
    /// The e_ident magic bytes are not the ELF magic.
    BadMagic,
    /// The ELF class is not ELFCLASS64.
    BadClass,
    /// The ELF byte order is not little-endian.
    BadEndian,
    /// The ELF type is not ET_EXEC.
    BadType,
    /// The ELF machine is not EM_X86_64.
    BadMachine,
    /// The entry point address is zero.
    ZeroEntry,
    /// The program-header count is zero.
    NoProgramHeaders,
    /// The program-header table is not contained in the image.
    PhdrOutOfBounds,
    /// A program header type is neither PT_LOAD nor PT_NULL.
    BadSegmentType,
    /// The image declares no PT_LOAD segment.
    NoLoadSegments,
    /// A segment's file size exceeds its memory size.
    FileszExceedsMemsz,
    /// A segment's file bytes are not contained in the image.
    SegmentNotInImage,
    /// A segment's virtual address is not a canonical 48-bit address.
    VaddrNotCanonical,
    /// A segment's virtual address is not page aligned.
    VaddrNotAligned,
    /// A segment does not fit the destination buffer.
    SegmentNotInBuffer,
    /// Two load segments target overlapping memory.
    SegmentOverlap,
    /// A relocation target is not aligned to the eight-byte slot.
    RelocMisaligned,
    /// A relocation target is outside the loaded image.
    RelocOutsideSegment,
    /// A mapping range is not fully canonical.
    MapNotCanonical,
    /// A mapping address or length is not page aligned.
    MapNotAligned,
    /// Two mappings cover overlapping virtual memory.
    MapOverlap,
    /// A mapping is both writable and executable.
    WxViolation,
    /// The memory map has no regions.
    EmptyMemoryMap,
    /// A memory region's base plus length overflows the address domain.
    RegionOverflow,
    /// Two usable memory regions overlap.
    RegionOverlap,
    /// A memory region kind tag has no classification.
    UnknownRegionKind,
}

impl fmt::Display for BootError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Boot diagnostics need human-readable loader failures without heap formatting (standards Law 6); fixed strings keep cost bounded and deterministic, and leak no untrusted input back to the caller.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 48 bytes; no allocation, no locks.
    // CEP:EVIDENCE: display table assertions in test_taxonomy_display_pins_every_variant in tests/boot_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            BootError::HeaderOutOfBounds => "image is shorter than the ELF64 header",
            BootError::BadMagic => "ELF magic bytes mismatch",
            BootError::BadClass => "ELF class is not ELF64",
            BootError::BadEndian => "ELF byte order is not little-endian",
            BootError::BadType => "ELF type is not ET_EXEC",
            BootError::BadMachine => "ELF machine is not x86-64",
            BootError::ZeroEntry => "entry point address is zero",
            BootError::NoProgramHeaders => "program header count is zero",
            BootError::PhdrOutOfBounds => "program header table is not contained in the image",
            BootError::BadSegmentType => "program header type is neither PT_LOAD nor PT_NULL",
            BootError::NoLoadSegments => "image has no PT_LOAD segment",
            BootError::FileszExceedsMemsz => "segment file size exceeds its memory size",
            BootError::SegmentNotInImage => "segment file bytes are not contained in the image",
            BootError::VaddrNotCanonical => "segment virtual address is not canonical",
            BootError::VaddrNotAligned => "segment virtual address is not page aligned",
            BootError::SegmentNotInBuffer => "segment does not fit the destination buffer",
            BootError::SegmentOverlap => "two load segments target overlapping memory",
            BootError::RelocMisaligned => "relocation target is not eight-byte aligned",
            BootError::RelocOutsideSegment => "relocation target is outside the loaded image",
            BootError::MapNotCanonical => "mapping range is not fully canonical",
            BootError::MapNotAligned => "mapping address or length is not page aligned",
            BootError::MapOverlap => "two mappings cover overlapping virtual memory",
            BootError::WxViolation => "mapping is both writable and executable",
            BootError::EmptyMemoryMap => "memory map has no regions",
            BootError::RegionOverflow => "memory region base plus length overflows",
            BootError::RegionOverlap => "two usable memory regions overlap",
            BootError::UnknownRegionKind => "memory region kind tag is not classified",
        };
        f.write_str(message)
    }
}

impl core::error::Error for BootError {}
