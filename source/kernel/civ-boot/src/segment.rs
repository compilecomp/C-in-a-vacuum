// CEP:FILE: source/kernel/civ-boot/src/segment.rs
// CEP:WHAT: Segment load planning: the resolved load-segment record with its span-containment predicate, the loaded-image result record, and the transactional two-pass segment loader over the caller's destination buffer (validate every segment's fit and pairwise non-overlap, then copy file bytes and zero the tail).
// CEP:WHY: design.md 2.2 ELF segment loader requires that a kernel image be placed into memory exactly once and fail closed before any memory is touched; the two-pass structure makes all-or-nothing placement a property of the code shape, discharged over symbolic segments by Kani (CIV-REQ-001/002, standards Law 6, threat model TM-1 image input and TM-2 caller buffer).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: load_segments fails closed with SegmentNotInBuffer or SegmentOverlap and leaves the destination byte-identical (no write happens before every segment passed validation); on success the destination holds exactly each segment's file bytes followed by its zero-filled tail.
// CEP:ASSUMES: The destination buffer is caller-provided memory modeling the load target: dest_base is the virtual address of dest[0] and the buffer must cover every segment's [p_vaddr, p_vaddr + p_memsz); segments were already structurally validated by ElfImage::new (file size within memory size, file bytes contained in the image, canonical page-aligned vaddr); zero-memory-size segments copy and clear nothing and overlap nothing.
// CEP:COST: O(l^2) validation comparisons over the load count plus O(total filesz + total memsz) byte traffic (the copy is a slice copy and the tail zero a slice fill, one pass per segment); no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-boot/tests/boot_tests.rs (test_segment_load_rejects_out_of_buffer_and_overlap, test_segment_load_copies_file_bytes_and_zeroes_the_tail); Kani harness proof_segment_load_transactional in source/kernel/civ-boot/src/proofs.rs.
// CEP:SECURITY: The image controls every address and size on the input side (threat model TM-1) and the caller controls the destination window (threat model TM-2): the fit and overlap checks bound what the image may claim inside the caller's buffer before any byte moves, so a hostile image cannot write outside the validated window or alias one segment over another.

//! Transactional segment loading over caller memory.

use crate::elf::ElfImage;
use crate::error::BootError;

/// One resolved PT_LOAD segment: where it loads and how big it is.
///
/// Produced only by `ElfImage::load_segment`, so the invariants
/// (filesz <= memsz, file extent inside the image, canonical
/// page-aligned vaddr) hold by construction for every record handed
/// out of the validation boundary.
// CEP:WHAT: The resolved load-segment geometry record.
// CEP:WHY: The loader, the relocation validator, and the caller's diagnostics need one plain Copy record of a validated segment instead of re-reading phdr bytes; private fields keep the geometry unfakeable outside the validation boundary (CIV-REQ-002, threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths (the constructors are the validation boundary's only outlets).
// CEP:ASSUMES: Every field invariant was proven by ElfImage::new before the record exists.
// CEP:COST: O(1) per accessor; Copy type with no drop glue.
// CEP:EVIDENCE: geometry round-trips in tests/boot_tests.rs; Kani harnesses proof_segment_load_transactional and proof_relocation_batch_transactional.
// CEP:SECURITY: Private fields; a caller cannot forge a segment record that bypasses the validated image.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    memsz: u64,
}

impl LoadSegment {
    /// Builds one resolved segment (crate-internal: the validated
    /// image is the only producer of segment records).
    // CEP:WHAT: Constructs one resolved segment record from validated phdr fields.
    // CEP:WHY: The image's segment resolution is the single producer; a crate-visible constructor keeps the private-field boundary without duplicating struct literals at the resolution site.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function over already-validated fields.
    // CEP:ASSUMES: The caller proved the segment invariants (the ElfImage walk does).
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: segment round-trip assertions in tests/boot_tests.rs.
    #[inline]
    pub(crate) const fn new(vaddr: u64, offset: u64, filesz: u64, memsz: u64) -> Self {
        Self {
            vaddr,
            offset,
            filesz,
            memsz,
        }
    }

    /// The segment's load virtual address (canonical, page-aligned).
    // CEP:WHAT: Returns the segment's load address.
    // CEP:WHY: The fit check and the caller's mapping plan key on the validated vaddr; the accessor is the single source.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from the validated image.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: fit and placement assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn vaddr(&self) -> u64 {
        self.vaddr
    }

    /// The segment's file offset (its extent is inside the image).
    // CEP:WHAT: Returns the segment's file offset.
    // CEP:WHY: The copy pass reads from this validated offset; the accessor marks where the raw offset becomes usable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from the validated image.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: copy-content assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// The segment's file size (at most its memory size).
    // CEP:WHAT: Returns the segment's file size.
    // CEP:WHY: The copy length is exactly this validated size; the accessor keeps the copy bound single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from the validated image.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: copy-length assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn filesz(&self) -> u64 {
        self.filesz
    }

    /// The segment's memory size (at least its file size).
    // CEP:WHAT: Returns the segment's memory size.
    // CEP:WHY: The fit check and the zero-fill tail length key on this size; the accessor keeps both bounds single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from the validated image.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: fit and zero-fill assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn memsz(&self) -> u64 {
        self.memsz
    }

    /// True when the byte span `[start, start + span)` lies inside
    /// this segment's memory range.
    ///
    /// Total over all inputs: the guards order the arithmetic so no
    /// subtraction underflows and no addition overflows.
    // CEP:WHAT: Decides span containment inside the segment's memory range.
    // CEP:WHY: The relocation validator must prove an eight-byte write lands inside loaded memory before any write; one total predicate shared by that gate keeps the arithmetic panic-free by shape (CIV-REQ-002, standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over all (u64, u64) pairs (guards prevent underflow and overflow).
    // CEP:ASSUMES: Half-open ranges; an empty segment (memsz zero) contains no nonzero span.
    // CEP:COST: O(1); at most one subtraction and two comparisons; const-evaluable.
    // CEP:EVIDENCE: containment assertions in tests/boot_tests.rs; Kani harness proof_relocation_batch_transactional.
    // CEP:SECURITY: Pure function of its arguments (design.md CIV-REQ-009); the relocation write gate is built on it.
    #[inline]
    pub const fn contains_span(&self, start: u64, span: u64) -> bool {
        if self.memsz < span {
            return false;
        }
        if start < self.vaddr {
            return false;
        }
        let into = start - self.vaddr;
        into <= self.memsz - span
    }
}

/// The result of a successful segment load.
///
/// Carries the validated entry point (where the kernel starts), the
/// top of the loaded image (the highest exclusive end of any
/// segment, where an initial stack may be placed above), and the
/// number of segments placed.
// CEP:WHAT: The loaded-image result record of the segment loader.
// CEP:WHY: design.md 2.2 (boot information structure, initial stack builder) consume exactly the entry, the image top, and the placement count; a Copy record produced only by a successful load keeps those values single-sourced and post-validation (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; the record exists only for a successful, transactional load.
// CEP:ASSUMES: The values describe the destination buffer the loader wrote; the caller keeps that buffer alive while consuming the record.
// CEP:COST: O(1) per accessor; Copy type with no drop glue.
// CEP:EVIDENCE: result assertions in tests/boot_tests.rs; Kani harness proof_segment_load_transactional.
// CEP:SECURITY: Private fields; a caller cannot forge a load result (design.md CIV-REQ-003).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LoadedImage {
    entry: u64,
    top: u64,
    segment_count: u16,
}

impl LoadedImage {
    /// The validated kernel entry point.
    // CEP:WHAT: Returns the loaded kernel's entry point.
    // CEP:WHY: The handoff record and the page plan carry the entry; the accessor keeps it single-sourced from the validated image.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from a successful load.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: entry assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// The exclusive end of the highest loaded segment.
    // CEP:WHAT: Returns the top of the loaded image.
    // CEP:WHY: The initial stack builder and the page plan's image mapping both need the image extent; one accessor keeps the extent and the loader's own bookkeeping identical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from a successful load (top is the maximum segment end, at least dest_base).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: top assertions in tests/boot_tests.rs; Kani harness proof_segment_load_transactional.
    #[inline]
    pub const fn top(&self) -> u64 {
        self.top
    }

    /// The number of segments placed into the destination.
    // CEP:WHAT: Returns the placed segment count.
    // CEP:WHY: Boot diagnostics and the plan builder cross-check the placed count against the image's load count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The record came from a successful load.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn segment_count(&self) -> u16 {
        self.segment_count
    }
}

/// Decides whether two segments' half-open memory ranges intersect;
/// empty segments (memory size zero) never intersect.
// CEP:WHAT: Range-intersection predicate for two load segments.
// CEP:WHY: The loader's no-alias law is exactly this predicate over every placed pair; u128 arithmetic keeps it total at the u64 boundary (CIV-REQ-001, memory safety: two segments must not overwrite one another).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over all segment pairs.
// CEP:ASSUMES: Half-open [vaddr, vaddr + memsz) ranges; validated segments (filesz <= memsz).
// CEP:COST: O(1); two u128 additions and at most four comparisons.
// CEP:EVIDENCE: overlap assertions in tests/boot_tests.rs; Kani harness proof_segment_load_transactional.
// CEP:SECURITY: Pure function of its arguments (design.md CIV-REQ-009).
fn segments_intersect(outer: &LoadSegment, inner: &LoadSegment) -> bool {
    if outer.memsz == 0 || inner.memsz == 0 {
        return false;
    }
    let outer_end = u128::from(outer.vaddr) + u128::from(outer.memsz);
    let inner_end = u128::from(inner.vaddr) + u128::from(inner.memsz);
    u128::from(outer.vaddr) < inner_end && u128::from(inner.vaddr) < outer_end
}

/// Loads every PT_LOAD segment of `image` into `dest`, which models
/// the memory at virtual address `dest_base`.
///
/// Two passes, all-or-nothing. The validation pass checks, for every
/// load segment, that `[p_vaddr, p_vaddr + p_memsz)` lies inside
/// `[dest_base, dest_base + dest.len())` and that no two segments'
/// ranges intersect; the first failure returns its error with the
/// destination untouched. The copy pass then, per segment, copies
/// `p_filesz` bytes from the image and zeroes `[p_filesz, p_memsz)`
/// in the destination, and returns the loaded-image record (entry,
/// image top, segment count).
// CEP:ID: CS-d04
// CEP:WHAT: Transactionally places every PT_LOAD segment into the caller's destination buffer: full fit and pairwise non-overlap validation before any write, then exact file copy plus zero-fill of each memory tail.
// CEP:WHY: design.md 2.2 ELF segment loader requires the whole image placed or nothing placed (a half-loaded kernel is unbootable and a silent partial write is exactly the unbounded failure standards Law 6 bans); the code shape (validation loop, then mutation loop) makes the transactionality checkable by Kani over symbolic segments (CIV-REQ-001/002, threat model TM-1/TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns SegmentNotInBuffer or SegmentOverlap with the destination byte-identical to the caller's input; on success every destination byte inside a segment range is exactly the segment's content (file bytes then zeros) and no byte outside the union of segment ranges was written; never panics (all indices are guarded by the validation pass before any slice access).
// CEP:ASSUMES: dest_base is the virtual address of dest[0]; segments were structurally validated by ElfImage::new; the destination is caller-owned scratch that models the load target (the real firmware memory window is ticket CEP-123).
// CEP:COST: O(l^2) comparisons plus O(total filesz + total memsz) byte traffic (slice copy and slice fill, one pass per segment); no allocation, no locks.
// CEP:EVIDENCE: test_segment_load_rejects_out_of_buffer_and_overlap and test_segment_load_copies_file_bytes_and_zeroes_the_tail in tests/boot_tests.rs; Kani harness proof_segment_load_transactional (destination-untouched on error, exact copy and zero-fill oracle on success).
// CEP:SECURITY: The fit check bounds image-chosen addresses inside the caller-chosen window before any write (threat model TM-1 controls addresses, TM-2 controls the window); the overlap check prevents one segment's bytes from aliasing another's (a hostile image cannot overwrite its own earlier segment through the later one).
pub fn load_segments(
    image: &ElfImage<'_>,
    dest: &mut [u8],
    dest_base: u64,
) -> Result<LoadedImage, BootError> {
    let loads = image.load_segment_count();
    let mut outer: u16 = 0;
    while outer < loads {
        let segment = image
            .load_segment(outer)
            .ok_or(BootError::SegmentNotInBuffer)?;
        if segment.vaddr() < dest_base {
            return Err(BootError::SegmentNotInBuffer);
        }
        let relative = segment.vaddr() - dest_base;
        let needed = relative.checked_add(segment.memsz());
        let fits = match needed {
            Some(end) => end <= dest.len() as u64,
            None => false,
        };
        if !fits {
            return Err(BootError::SegmentNotInBuffer);
        }
        let mut inner: u16 = 0;
        while inner < outer {
            let other = image
                .load_segment(inner)
                .ok_or(BootError::SegmentNotInBuffer)?;
            if segments_intersect(&segment, &other) {
                return Err(BootError::SegmentOverlap);
            }
            inner += 1;
        }
        outer += 1;
    }
    let bytes = image.image_bytes();
    let mut top = dest_base;
    let mut placed: u16 = 0;
    while placed < loads {
        let segment = image
            .load_segment(placed)
            .ok_or(BootError::SegmentNotInBuffer)?;
        let at = (segment.vaddr() - dest_base) as usize;
        let file_at = segment.offset() as usize;
        let file_len = segment.filesz() as usize;
        let mem_len = segment.memsz() as usize;
        dest[at..at + file_len].copy_from_slice(&bytes[file_at..file_at + file_len]);
        dest[at + file_len..at + mem_len].fill(0);
        let end = segment.vaddr().wrapping_add(segment.memsz());
        if end > top {
            top = end;
        }
        placed += 1;
    }
    Ok(LoadedImage {
        entry: image.entry(),
        top,
        segment_count: loads,
    })
}
