// CEP:FILE: source/kernel/civ-boot/src/relocate.rs
// CEP:WHAT: R_X86_64_RELATIVE relocation processing over the loaded image: the caller-built relocation record, and the transactional batch processor that validates every entry (eight-byte alignment, containment inside a loaded segment and inside the destination buffer) before applying any write, applying each slot as the wrapping sum of the load delta and the entry addend.
// CEP:WHY: design.md 2.2 relocation processor and 13.3 relocation verifier require relocation entries to be validated before any address is patched and the whole batch to be atomic; the two-pass structure (validate every entry, then write every slot) makes all-or-nothing semantics a property of the code shape, discharged over symbolic entries by Kani (CIV-REQ-001/002, standards Law 6, threat model TM-1 image-controlled targets and TM-2 caller-built entries).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: apply_relocations fails closed with RelocMisaligned or RelocOutsideSegment and leaves the destination byte-identical (no write happens before every entry passed validation); on success every entry's eight-byte slot holds the little-endian wrapping sum delta + addend, applied in entry order.
// CEP:ASSUMES: The destination is the post-load_segments buffer for the same image at the same dest_base (the relocation targets are link-time virtual addresses inside loaded segments); the load delta is caller-supplied (zero for an identity placement); entries are a caller-provided slice and may overlap one another's slots, in which case later entries win in entry order.
// CEP:COST: O(e * l) validation (each entry is checked against every loaded segment's containment predicate) plus O(e) writes of eight bytes each; no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-boot/tests/boot_tests.rs (test_relocation_rejects_misaligned_outside_and_stays_atomic, test_relocation_applies_wrapping_delta_in_order); Kani harness proof_relocation_batch_transactional in source/kernel/civ-boot/src/proofs.rs.
// CEP:SECURITY: Relocation targets are image- and caller-controlled addresses (threat model TM-1/TM-2): every target is proven aligned and inside loaded memory before any write, so a hostile entry cannot redirect a patch outside the loaded image, and the wrapping sum is the documented total arithmetic (no panic at the u64 boundary).

//! Transactional R_X86_64_RELATIVE relocation over the loaded image.

use crate::elf::{write_u64_le, ElfImage};
use crate::error::BootError;

/// The R_X86_64_RELATIVE slot alignment and size, in bytes.
// CEP:WHAT: The relocation slot width and alignment constant.
// CEP:WHY: Standards Law 7: one named constant keeps the alignment check and the span length identical wherever relocations are validated, instead of a scattered literal.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The ABI fixes the relative-relocation slot at eight bytes, eight-byte aligned.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: alignment and span assertions in tests/boot_tests.rs; Kani harness proof_relocation_batch_transactional.
pub const RELOC_SLOT: u64 = 8;

/// One R_X86_64_RELATIVE relocation entry.
///
/// `target` is the virtual address of the eight-byte slot to patch
/// and `addend` is the link-time payload; the processor stores
/// `delta.wrapping_add(addend)` at the slot.
// CEP:WHAT: The caller-built relocation record (target address and addend).
// CEP:WHY: design.md 2.2 relocation processor consumes entries as data; plain public fields keep the record caller-buildable input (the validation boundary is apply_relocations), matching the loader's treatment of image bytes as untrusted input (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths (apply_relocations is the failure boundary).
// CEP:ASSUMES: Entries are untrusted until validated; the addend participates in wrapping arithmetic by contract.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: entry round-trips across the relocation tests; Kani harness proof_relocation_batch_transactional.
// CEP:SECURITY: Public fields are deliberate: the record is input data, and every field is validated at the batch boundary (threat model TM-2, design.md CIV-REQ-012).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelocEntry {
    /// Virtual address of the eight-byte slot to patch.
    pub target: u64,
    /// Link-time addend stored into the slot as delta + addend.
    pub addend: u64,
}

/// Applies every R_X86_64_RELATIVE entry to the loaded image in
/// `dest`, which models memory at virtual address `dest_base`.
///
/// Two passes, all-or-nothing. The validation pass checks, for every
/// entry in order: the target is eight-byte aligned; the span
/// `[target, target + 8)` lies inside some loaded segment of the
/// image; and the same span lies inside `[dest_base,
/// dest_base + dest.len())`. The first failure returns its error
/// with the destination untouched. The apply pass then writes, per
/// entry in order, the little-endian `delta.wrapping_add(addend)`
/// into the slot at `target - dest_base`.
// CEP:ID: CS-d05
// CEP:WHAT: Transactionally applies a relocation batch: every entry is proven aligned and inside the loaded image and destination buffer before any write, then each slot receives the exact wrapping delta-plus-addend in entry order.
// CEP:WHY: design.md 2.2 relocation processor and 13.3 relocation verifier make pre-write validation and batch atomicity mandatory (a half-relocated kernel jumps through half-fixed pointers, the unbounded failure standards Law 6 bans); the two-pass code shape lets Kani prove destination-untouched on error and the exact wrapping write on success (CIV-REQ-001/002).
// CEP:STATUS: complete
// CEP:FAILURE: Returns RelocMisaligned or RelocOutsideSegment with the destination byte-identical; on success each written slot equals the little-endian wrapping sum and no byte outside the union of entry spans changed; never panics (target arithmetic is guarded by the alignment, segment-containment, and buffer-containment checks before any index is formed).
// CEP:ASSUMES: dest is the post-load buffer for image at the same dest_base; entries may overlap slots (later entries win in order); delta is the load bias (zero for identity placement).
// CEP:COST: O(e * l) validation comparisons plus O(e) eight-byte writes; no allocation, no locks.
// CEP:EVIDENCE: test_relocation_rejects_misaligned_outside_and_stays_atomic and test_relocation_applies_wrapping_delta_in_order in tests/boot_tests.rs; Kani harness proof_relocation_batch_transactional (untouched-on-error, exact-wrapping-write oracle, order exactness).
// CEP:SECURITY: A forged target cannot escape the loaded image (segment containment), cannot escape the caller's buffer (buffer containment), and cannot misalign a slot (alignment gate); the wrapping sum cannot panic at the u64 boundary (threat model TM-1/TM-2, design.md CIV-REQ-012).
pub fn apply_relocations(
    image: &ElfImage<'_>,
    dest: &mut [u8],
    dest_base: u64,
    delta: u64,
    entries: &[RelocEntry],
) -> Result<(), BootError> {
    for entry in entries {
        if entry.target % RELOC_SLOT != 0 {
            return Err(BootError::RelocMisaligned);
        }
        let mut span_ok = false;
        let mut cursor: u16 = 0;
        while cursor < image.load_segment_count() {
            let segment = image
                .load_segment(cursor)
                .ok_or(BootError::RelocOutsideSegment)?;
            if segment.contains_span(entry.target, RELOC_SLOT) {
                span_ok = true;
            }
            cursor += 1;
        }
        if !span_ok {
            return Err(BootError::RelocOutsideSegment);
        }
        if entry.target < dest_base {
            return Err(BootError::RelocOutsideSegment);
        }
        let relative = entry.target - dest_base;
        let in_buffer = match relative.checked_add(RELOC_SLOT) {
            Some(end) => end <= dest.len() as u64,
            None => false,
        };
        if !in_buffer {
            return Err(BootError::RelocOutsideSegment);
        }
    }
    for entry in entries {
        let at = (entry.target - dest_base) as usize;
        let value = delta.wrapping_add(entry.addend);
        if write_u64_le(dest, at, value).is_none() {
            return Err(BootError::RelocOutsideSegment);
        }
    }
    Ok(())
}
