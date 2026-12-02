// CEP:FILE: source/kernel/civ-boot/src/proofs.rs
// CEP:WHAT: Shared Kani harness scaffolding for the bootloader model (the harness-owned little-endian field codecs and the valid-identity header stamp, independent of the parser under proof) plus the ELF header validation totality harness; the segment, relocation, page-plan, and boot-info harnesses live in their own proofs_<aspect>.rs modules.
// CEP:WHY: design.md 2.2 and CIV-REQ-001/012 make fail-closed header validation a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped source over a fully symbolic firmware-delivered header (threat model TM-1), not against a review comment; the shared codecs keep every harness image a harness-owned artifact (standards 54.4 model fidelity) while keeping each FV-1 file inside the 400-line atomic-file bound.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: the header harness builds one image of ELF header plus a two-entry program-header table with fully symbolic identity fields (magic bytes, class, byte order, type, machine, entry, phdr offset, phdr count); the image length is fixed at one hundred seventy-six bytes. Per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_<name>; per-harness logs at integration in verification/evidence/kani/; status per the proof registry.
// CEP:SECURITY: Harnesses model adversarial firmware and caller inputs with kani::any over the declared bounds (security/threat_model.md TM-1, TM-2).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-boot --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: header fields are fully symbolic but the image length is fixed; the segment, relocation, page-plan, and boot-info refinements are declared in their own proofs_<aspect>.rs files. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/boot_tests.rs and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! Shared Kani proof scaffolding and the ELF header totality harness.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in the proof registry. The
//! segment, relocation, page-plan, and boot-info harnesses live in
//! `proofs_segment.rs`, `proofs_relocation.rs`, `proofs_page_plan.rs`,
//! and `proofs_boot_info.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::elf::{
    ElfHeader, EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ELF_HEADER_SIZE, ELF_MAGIC, EM_X86_64,
    ET_EXEC, E_ENTRY_OFF, E_MACHINE_OFF, E_PHNUM_OFF, E_PHOFF_OFF, E_TYPE_OFF, PHENT_SIZE,
    P_FILESZ_OFF, P_MEMSZ_OFF, P_OFFSET_OFF, P_TYPE_OFF, P_VADDR_OFF,
};
use crate::error::BootError;

/// Entry point constant for harness images (nonzero by construction).
pub(crate) const PROOF_ENTRY: u64 = 0x100000;
/// Program-header count of the header harness image.
pub(crate) const H1_PHDR_COUNT: usize = 2;
/// Image length of the header harness (header plus its table).
pub(crate) const H1_IMAGE_LEN: usize = ELF_HEADER_SIZE + H1_PHDR_COUNT * PHENT_SIZE as usize;
/// Bits per byte in the harness byte codecs.
pub(crate) const ORACLE_BITS: usize = 8;

// CEP:WHAT: Writes one little-endian u16 field at a byte offset.
// CEP:WHY: Harness images are built from symbolic field values; an independent writer keeps the oracle's byte layout a harness-owned artifact (standards 54.4 model fidelity: the shipped parser, a harness-built input).
// CEP:STATUS: complete
// CEP:FAILURE: none; the offsets are harness constants inside the fixed-size image arrays.
// CEP:ASSUMES: The offset plus two bytes lies inside the image (harness invariant).
// CEP:COST: O(1); a two-iteration loop.
// CEP:EVIDENCE: harness image construction across this file and the proofs_<aspect>.rs modules.
pub(crate) fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    let mut index = 0;
    while index < 2 {
        let shift = index * ORACLE_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

// CEP:WHAT: Writes one little-endian u64 field at a byte offset.
// CEP:WHY: Harness images carry symbolic address and size fields; the harness-owned writer keeps the input construction independent of the parser under proof (standards 54.4).
// CEP:STATUS: complete
// CEP:FAILURE: none; the offsets are harness constants inside the fixed-size image arrays.
// CEP:ASSUMES: The offset plus eight bytes lies inside the image (harness invariant).
// CEP:COST: O(1); an eight-iteration loop.
// CEP:EVIDENCE: harness image construction across this file and the proofs_<aspect>.rs modules.
pub(crate) fn put_u64(image: &mut [u8], offset: usize, value: u64) {
    let mut index = 0;
    while index < 8 {
        let shift = index * ORACLE_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

// CEP:WHAT: Stamps the fixed ELF magic bytes into an image prefix.
// CEP:WHY: Harnesses with a valid-by-construction identity share the magic stamp; the helper keeps the header writer below the statement threshold.
// CEP:STATUS: complete
// CEP:FAILURE: none; the magic length is the fixed four-byte constant.
// CEP:ASSUMES: The image covers the e_ident prefix.
// CEP:COST: O(1); a four-iteration loop.
// CEP:EVIDENCE: harness image construction in this file and proofs_segment.rs/proofs_relocation.rs.
pub(crate) fn stamp_magic(image: &mut [u8]) {
    let mut index = 0;
    while index < ELF_MAGIC.len() {
        image[index] = ELF_MAGIC[index];
        index += 1;
    }
}

// CEP:WHAT: Stamps a valid ELF64 identity header (magic, class, byte order, type, machine, entry, phdr offset and count) into an image.
// CEP:WHY: The segment and relocation harnesses need a header that is valid by construction so their proofs target the loader and relocation semantics, not header validation (which the header harness covers separately).
// CEP:STATUS: complete
// CEP:FAILURE: none; all offsets are the fixed header constants inside the image.
// CEP:ASSUMES: The image covers the fixed ELF64 header.
// CEP:COST: O(1); fixed field writes.
// CEP:EVIDENCE: harness image construction in proofs_segment.rs and proofs_relocation.rs.
pub(crate) fn stamp_header(image: &mut [u8], entry: u64, phoff: u64, phnum: u16) {
    stamp_magic(image);
    image[EI_CLASS] = ELFCLASS64;
    image[EI_DATA] = ELFDATA2LSB;
    put_u16(image, E_TYPE_OFF, ET_EXEC);
    put_u16(image, E_MACHINE_OFF, EM_X86_64);
    put_u64(image, E_ENTRY_OFF, entry);
    put_u64(image, E_PHOFF_OFF, phoff);
    put_u16(image, E_PHNUM_OFF, phnum);
}

// CEP:WHAT: Writes one program header's load-relevant fields into an image's table.
// CEP:WHY: The segment and relocation harnesses build phdr tables from symbolic geometry; one harness-owned writer keeps the layout independent of the parser under proof.
// CEP:STATUS: complete
// CEP:FAILURE: none; the index is a harness constant and the table is contained by construction.
// CEP:ASSUMES: The image covers the header and the full table.
// CEP:COST: O(1); five fixed field writes.
// CEP:EVIDENCE: harness image construction in proofs_segment.rs and proofs_relocation.rs.
pub(crate) fn put_phdr(
    image: &mut [u8],
    index: usize,
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
) {
    let base = ELF_HEADER_SIZE + index * PHENT_SIZE as usize;
    put_u32(image, base + P_TYPE_OFF, p_type);
    put_u64(image, base + P_OFFSET_OFF, p_offset);
    put_u64(image, base + P_VADDR_OFF, p_vaddr);
    put_u64(image, base + P_FILESZ_OFF, p_filesz);
    put_u64(image, base + P_MEMSZ_OFF, p_memsz);
}

// CEP:WHAT: Writes one little-endian u32 field at a byte offset.
// CEP:WHY: Program-header types are u32; the harness-owned writer completes the input codec set.
// CEP:STATUS: complete
// CEP:FAILURE: none; the offsets are harness constants inside the image.
// CEP:ASSUMES: The offset plus four bytes lies inside the image (harness invariant).
// CEP:COST: O(1); a four-iteration loop.
// CEP:EVIDENCE: harness image construction across this file and the proofs_<aspect>.rs modules.
pub(crate) fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    let mut index = 0;
    while index < 4 {
        let shift = index * ORACLE_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

/// Harness: ELF header validation totality. Over a fully symbolic
/// header (magic bytes, class, byte order, type, machine, entry,
/// phdr offset, and phdr count; the image carries a two-entry
/// table), `ElfHeader::parse` never panics, returns Ok exactly
/// when every identity condition holds (magic, ELFCLASS64,
/// little-endian, ET_EXEC, EM_X86_64, nonzero entry, nonzero phdr
/// count, table contained in the image), every rejection stays
/// inside the closed header error set, and every accepted field
/// round-trips.
// CEP:ID: CS-e01
// CEP:WHAT: Proves header parse totality and the exact accepted iff over the full symbolic header field space of a fixed-length image.
// CEP:WHY: Discharges the fail-closed identity gate (design.md 2.2 ELF header validator; CIV-REQ-001/012): no forged header panics the parser, acceptance is exactly the conjunction of the documented conditions, and the error space is closed.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness.
// CEP:ASSUMES: Declared model bound: one image of ELF header plus a two-entry program-header table (a hundred seventy-six bytes) with fully symbolic header fields; the phdr table bytes are irrelevant to the header parse.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_elf_header_validation_total; log at integration in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(32)]
fn proof_elf_header_validation_total() {
    let mut image = [0u8; H1_IMAGE_LEN];
    let magic = [kani::any(), kani::any(), kani::any(), kani::any()];
    let class: u8 = kani::any();
    let data: u8 = kani::any();
    let e_type: u16 = kani::any();
    let machine: u16 = kani::any();
    let entry: u64 = kani::any();
    let phoff: u64 = kani::any();
    let phnum: u16 = kani::any();
    let mut index = 0;
    while index < magic.len() {
        image[index] = magic[index];
        index += 1;
    }
    image[EI_CLASS] = class;
    image[EI_DATA] = data;
    put_u16(&mut image, E_TYPE_OFF, e_type);
    put_u16(&mut image, E_MACHINE_OFF, machine);
    put_u64(&mut image, E_ENTRY_OFF, entry);
    put_u64(&mut image, E_PHOFF_OFF, phoff);
    put_u16(&mut image, E_PHNUM_OFF, phnum);

    let result = ElfHeader::parse(&image);

    let magic_ok = magic[0] == ELF_MAGIC[0]
        && magic[1] == ELF_MAGIC[1]
        && magic[2] == ELF_MAGIC[2]
        && magic[3] == ELF_MAGIC[3];
    let contained =
        u128::from(phoff) + u128::from(phnum) * u128::from(PHENT_SIZE) <= H1_IMAGE_LEN as u128;
    let expected_ok = magic_ok
        && class == ELFCLASS64
        && data == ELFDATA2LSB
        && e_type == ET_EXEC
        && machine == EM_X86_64
        && entry != 0
        && phnum >= 1
        && contained;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "header acceptance is not the exact iff of its conditions"
    );
    if let Ok(header) = result {
        assert_eq!(header.entry(), entry, "accepted entry did not round-trip");
        assert_eq!(header.phoff(), phoff, "accepted phoff did not round-trip");
        assert_eq!(header.phnum(), phnum, "accepted phnum did not round-trip");
    }
    if let Err(err) = result {
        assert!(
            matches!(
                err,
                BootError::HeaderOutOfBounds
                    | BootError::BadMagic
                    | BootError::BadClass
                    | BootError::BadEndian
                    | BootError::BadType
                    | BootError::BadMachine
                    | BootError::ZeroEntry
                    | BootError::NoProgramHeaders
                    | BootError::PhdrOutOfBounds
            ),
            "header rejection left the closed error set"
        );
    }
}
