// CEP:FILE: source/kernel/civ-boot/tests/boot_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the bootloader model's ELF side: ELF header identity faults, program-header type, size, and address faults, segment destination fit and overlap rejection with transactionality, exact copy and zero-fill placement, and relocation misalignment, escape, and atomicity with wrapping order; the page-plan, boot-info, and taxonomy scenarios live in tests/boot_plan_tests.rs.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 2.2 and 13.3 make fail-closed validation, all-or-nothing placement, and batch-atomic relocation the properties kernel initialization must see pinned before it trusts the boot path (CIV-REQ-001/002/012; threat model TM-1 firmware image, TM-2 caller buffers and entries).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for image and destination buffers, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); the largest scenario builds a two-page destination window.
// CEP:EVIDENCE: cargo test -p civ-boot output.
// CEP:SECURITY: Scenarios model adversarial firmware and callers: foreign binaries, mislabeled identities, truncated tables, escaping file extents, non-canonical and misaligned addresses, aliased segments, and misaligned and escaping relocation targets (threat model TM-1, TM-2).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-boot ElfHeader, ElfImage, load_segments, apply_relocations
// CEP:TEST-QUOTA: 6 scenarios in this file; the crate's 10 live across boot_tests.rs and boot_plan_tests.rs; Kani bounded proofs per the proofs*.rs modules (5 harnesses)
// CEP:TEST-DISTRIBUTION: 6 worst-case/adversarial in this file (happy paths embedded inside the placement scenarios); the crate's 1 middle scenario lives in boot_plan_tests.rs
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-boot output

//! Adversarial tests for the bootloader model's ELF side.

use civ_boot::elf::{
    ElfHeader, ElfImage, EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ELF_HEADER_SIZE, ELF_MAGIC,
    EM_X86_64, ET_EXEC, E_ENTRY_OFF, E_MACHINE_OFF, E_PHNUM_OFF, E_PHOFF_OFF, E_TYPE_OFF,
    PHENT_SIZE, PT_LOAD, PT_NULL, P_FILESZ_OFF, P_MEMSZ_OFF, P_OFFSET_OFF, P_TYPE_OFF, P_VADDR_OFF,
};
use civ_boot::page_build::PAGE_SIZE;
use civ_boot::relocate::{apply_relocations, RelocEntry, RELOC_SLOT};
use civ_boot::segment::load_segments;
use civ_boot::BootError;

/// Program-header slots of the test image.
const TEST_PHDR_COUNT: usize = 2;
/// Payload bytes of the test image.
const TEST_PAYLOAD_LEN: usize = 8;
/// Test image length (header, two program headers, payload).
const TEST_IMAGE_LEN: usize =
    ELF_HEADER_SIZE + TEST_PHDR_COUNT * PHENT_SIZE as usize + TEST_PAYLOAD_LEN;
/// File offset where the test payload begins.
const PAYLOAD_AT: u64 = (ELF_HEADER_SIZE + TEST_PHDR_COUNT * PHENT_SIZE as usize) as u64;
/// Destination fill byte used as the untouched witness.
const SENTINEL: u8 = 0xa5;
/// Kernel entry point of valid test images.
const KERNEL_ENTRY: u64 = 0x100000;
/// First load address of the test layout.
const SEG_A: u64 = PAGE_SIZE;
/// Second load address of the test layout.
const SEG_B: u64 = PAGE_SIZE * 2;
/// Third load address of the test layout.
const SEG_C: u64 = PAGE_SIZE * 3;
/// Payload bytes copied by the placement scenarios.
const PAYLOAD: [u8; TEST_PAYLOAD_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];
/// File size smaller than the memory size (copy plus zero tail).
const FILES_HALF: u64 = 4;
/// Memory size spanning copy plus tail.
const MEMS_SPAN: u64 = 12;
/// Memory size of the small segment window.
const MEMS_SMALL: u64 = 8;
/// Memory size of the full sixteen-byte window.
const MEMS_FULL: u64 = 16;
/// Window length covering two pages.
const WINDOW_LEN: usize = PAGE_SIZE as usize + MEMS_SMALL as usize;
/// One-past-a-page target used as a misalignment witness.
const MISALIGN_BUMP: u64 = 4;
/// Non-canonical address at the start of the canonical hole.
const HOLE_START: u64 = 1u64 << 47;
/// Two pages of bytes.
const TWO_PAGES: u64 = PAGE_SIZE * 2;
/// Bits per byte for the test field writers.
const TEST_BITS: usize = 8;
/// A program-header type outside the load/null pair.
const FOREIGN_TYPE: u32 = 3;
/// First distinct relocation addend.
const ADDEND_FIRST: u64 = 0x11;
/// Second distinct relocation addend.
const ADDEND_SECOND: u64 = 0x22;

/// Builds a test image with a valid ELF64 identity header and space
/// for two program headers plus payload.
// CEP:WHAT: Builds the valid-identity test image skeleton.
// CEP:WHY: Every scenario needs one shared valid header so the fault under test is the only difference from the happy path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(TEST_IMAGE_LEN) per call; test-side only.
// CEP:EVIDENCE: image construction across the suite.
fn base_image(phnum: u16) -> Vec<u8> {
    let mut image = vec![0u8; TEST_IMAGE_LEN];
    stamp_magic(&mut image);
    image[EI_CLASS] = ELFCLASS64;
    image[EI_DATA] = ELFDATA2LSB;
    put_u16(&mut image, E_TYPE_OFF, ET_EXEC);
    put_u16(&mut image, E_MACHINE_OFF, EM_X86_64);
    put_u64(&mut image, E_ENTRY_OFF, KERNEL_ENTRY);
    put_u64(&mut image, E_PHOFF_OFF, ELF_HEADER_SIZE as u64);
    put_u16(&mut image, E_PHNUM_OFF, phnum);
    image
}

/// Stamps the ELF magic bytes into an image prefix.
// CEP:WHAT: Writes the four magic bytes.
// CEP:WHY: Shared scaffolding for the identity-valid image skeleton.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The image covers the e_ident prefix.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: image construction across the suite.
fn stamp_magic(image: &mut [u8]) {
    let mut index = 0;
    while index < ELF_MAGIC.len() {
        image[index] = ELF_MAGIC[index];
        index += 1;
    }
}

/// Writes one little-endian u16 field.
// CEP:WHAT: Writes a u16 test field.
// CEP:WHY: Test images are built field by field; the shared writer keeps the layout identical across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset plus two bytes lies inside the image.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: image construction across the suite.
fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    let mut index = 0;
    while index < 2 {
        let shift = index * TEST_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

/// Writes one little-endian u32 field.
// CEP:WHAT: Writes a u32 test field.
// CEP:WHY: Program-header types are u32; the shared writer keeps the phdr layout identical across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset plus four bytes lies inside the image.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: phdr construction across the suite.
fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    let mut index = 0;
    while index < 4 {
        let shift = index * TEST_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

/// Writes one little-endian u64 field.
// CEP:WHAT: Writes a u64 test field.
// CEP:WHY: Address and size fields are u64; the shared writer keeps the layout identical across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset plus eight bytes lies inside the image.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: image construction across the suite.
fn put_u64(image: &mut [u8], offset: usize, value: u64) {
    let mut index = 0;
    while index < TEST_PAYLOAD_LEN {
        let shift = index * TEST_BITS;
        image[offset + index] = (value >> shift) as u8;
        index += 1;
    }
}

/// Writes one program header's load-relevant fields.
// CEP:WHAT: Writes one test program header.
// CEP:WHY: Scenarios vary segment geometry; one writer keeps the phdr layout identical across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The image covers the header and the two-slot table.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: phdr construction across the suite.
fn put_phdr(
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

/// Copies the payload bytes into the image's payload area.
// CEP:WHAT: Installs the test payload.
// CEP:WHY: Placement scenarios assert exact copy content; one payload installer keeps the source bytes shared.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The image covers the payload area.
// CEP:COST: O(TEST_PAYLOAD_LEN); test-side only.
// CEP:EVIDENCE: copy assertions in the placement scenarios.
fn set_payload(image: &mut [u8]) {
    let at = PAYLOAD_AT as usize;
    let mut index = 0;
    while index < TEST_PAYLOAD_LEN {
        image[at + index] = PAYLOAD[index];
        index += 1;
    }
}

/// Builds a one-segment valid image loaded at the given address.
// CEP:WHAT: Builds the canonical one-segment test image at a chosen load address.
// CEP:WHY: Loader and relocation scenarios need a shared valid image so the fault under test is the only difference.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the file size equals the memory size of the segment.
// CEP:COST: O(TEST_IMAGE_LEN); test-side only.
// CEP:EVIDENCE: loader and relocation scenarios.
fn one_segment_image(vaddr: u64, memsz: u64) -> Vec<u8> {
    let mut image = base_image(1);
    put_phdr(
        &mut image,
        0,
        PT_LOAD,
        PAYLOAD_AT,
        vaddr,
        TEST_PAYLOAD_LEN as u64,
        memsz,
    );
    set_payload(&mut image);
    image
}

#[test]
// CEP:ID: CS-d08
// CEP:WHAT: Rejects short images and every identity fault (magic, class, byte order, type, machine, zero entry, zero phdr count, uncontained table) with the exact variant, and round-trips a valid header.
// CEP:WHY: The header identity gate is the first boot trust decision (design.md 2.2 ELF header validator; CIV-REQ-012, threat model TM-1); exact variants keep boot diagnostics deterministic.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_header_rejects_short_image_and_identity_faults.
fn test_header_rejects_short_image_and_identity_faults() {
    let short = vec![0u8; ELF_HEADER_SIZE - 1];
    assert_eq!(
        ElfHeader::parse(&short).unwrap_err(),
        BootError::HeaderOutOfBounds
    );

    let mut image = base_image(2);
    image[0] = 0;
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::BadMagic);

    let mut image = base_image(2);
    image[EI_CLASS] = ELFCLASS64 + 1;
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::BadClass);

    let mut image = base_image(2);
    image[EI_DATA] = ELFDATA2LSB + 1;
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::BadEndian);

    let mut image = base_image(2);
    put_u16(&mut image, E_TYPE_OFF, ET_EXEC + 1);
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::BadType);

    let mut image = base_image(2);
    put_u16(&mut image, E_MACHINE_OFF, EM_X86_64 + 1);
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::BadMachine);

    let mut image = base_image(2);
    put_u64(&mut image, E_ENTRY_OFF, 0);
    assert_eq!(ElfHeader::parse(&image).unwrap_err(), BootError::ZeroEntry);

    let mut image = base_image(2);
    put_u16(&mut image, E_PHNUM_OFF, 0);
    assert_eq!(
        ElfHeader::parse(&image).unwrap_err(),
        BootError::NoProgramHeaders
    );

    let mut image = base_image(2);
    put_u64(&mut image, E_PHOFF_OFF, TEST_IMAGE_LEN as u64);
    assert_eq!(
        ElfHeader::parse(&image).unwrap_err(),
        BootError::PhdrOutOfBounds
    );

    let mut image = base_image(2);
    put_u64(&mut image, E_PHOFF_OFF, u64::MAX);
    assert_eq!(
        ElfHeader::parse(&image).unwrap_err(),
        BootError::PhdrOutOfBounds
    );

    let image = base_image(2);
    let header = ElfHeader::parse(&image).expect("valid header must parse");
    assert_eq!(header.entry(), KERNEL_ENTRY);
    assert_eq!(header.phoff(), ELF_HEADER_SIZE as u64);
    assert_eq!(header.phnum(), 2);
}

#[test]
// CEP:ID: CS-d09
// CEP:WHAT: Rejects every program-header fault (foreign type, file size above memory size, escaping file extent including the overflow arm, no load segments, non-canonical and misaligned addresses) and pins the segment accessors of a valid table.
// CEP:WHY: The phdr walk bounds what image-controlled geometry may claim before any placement (design.md 2.2 ELF segment validator; CIV-REQ-012, threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_program_headers_reject_types_sizes_and_addresses.
fn test_program_headers_reject_types_sizes_and_addresses() {
    let mut image = base_image(2);
    put_phdr(
        &mut image,
        0,
        FOREIGN_TYPE,
        PAYLOAD_AT,
        SEG_A,
        MEMS_SMALL,
        MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::BadSegmentType
    );

    let mut image = base_image(2);
    put_phdr(
        &mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, MEMS_FULL, MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::FileszExceedsMemsz
    );

    let mut image = base_image(2);
    put_phdr(
        &mut image,
        0,
        PT_LOAD,
        TEST_IMAGE_LEN as u64,
        SEG_A,
        MEMS_SMALL,
        MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::SegmentNotInImage
    );

    let mut image = base_image(2);
    put_phdr(
        &mut image,
        0,
        PT_LOAD,
        u64::MAX,
        SEG_A,
        MEMS_SMALL,
        MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::SegmentNotInImage
    );

    let mut image = base_image(2);
    put_phdr(&mut image, 0, PT_NULL, 0, 0, 0, 0);
    put_phdr(&mut image, 1, PT_NULL, 0, 0, 0, 0);
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::NoLoadSegments
    );

    let mut image = base_image(2);
    put_phdr(
        &mut image, 0, PT_LOAD, PAYLOAD_AT, HOLE_START, MEMS_SMALL, MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::VaddrNotCanonical
    );

    let mut image = base_image(2);
    put_phdr(
        &mut image,
        0,
        PT_LOAD,
        PAYLOAD_AT,
        SEG_A + MISALIGN_BUMP,
        MEMS_SMALL,
        MEMS_SMALL,
    );
    assert_eq!(
        ElfImage::new(&image).unwrap_err(),
        BootError::VaddrNotAligned
    );

    let mut image = base_image(2);
    put_phdr(&mut image, 0, PT_NULL, 0, SEG_A, 0, 0);
    put_phdr(
        &mut image, 1, PT_LOAD, PAYLOAD_AT, SEG_A, MEMS_SMALL, MEMS_SMALL,
    );
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("mixed table must validate");
    assert_eq!(elf.entry(), KERNEL_ENTRY);
    assert_eq!(elf.program_header_count(), 2);
    assert_eq!(elf.load_segment_count(), 1);
    let segment = elf.load_segment(0).expect("the load segment resolves");
    assert_eq!(segment.vaddr(), SEG_A);
    assert_eq!(segment.offset(), PAYLOAD_AT);
    assert_eq!(segment.filesz(), MEMS_SMALL);
    assert_eq!(segment.memsz(), MEMS_SMALL);
    assert!(elf.load_segment(1).is_none());
}

#[test]
// CEP:ID: CS-d10
// CEP:WHAT: Rejects segments outside the destination window (below the base, beyond the end) and overlapping segments, with the destination byte-identical after every rejection, and places a valid two-segment image.
// CEP:WHY: All-or-nothing placement is the loader's core contract (design.md 2.2 ELF segment loader; CIV-REQ-002): a hostile image must never leave a partially written destination.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; destination windows are test-side allocations.
// CEP:COST: offline test execution; snapshot comparisons per rejection.
// CEP:EVIDENCE: cargo test -p civ-boot test_segment_load_rejects_out_of_buffer_and_overlap.
fn test_segment_load_rejects_out_of_buffer_and_overlap() {
    let below = one_segment_image(SEG_A, MEMS_FULL);
    let elf = ElfImage::new(&below).expect("image validates");
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    assert_eq!(
        load_segments(&elf, &mut dest, SEG_B).unwrap_err(),
        BootError::SegmentNotInBuffer
    );
    assert!(dest.iter().all(|byte| *byte == SENTINEL));

    let beyond = one_segment_image(SEG_C, MEMS_FULL);
    let elf = ElfImage::new(&beyond).expect("image validates");
    let mut dest = vec![SENTINEL; WINDOW_LEN];
    assert_eq!(
        load_segments(&elf, &mut dest, SEG_B).unwrap_err(),
        BootError::SegmentNotInBuffer
    );
    assert!(dest.iter().all(|byte| *byte == SENTINEL));

    let mut image = base_image(1);
    put_phdr(&mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, 0, TWO_PAGES);
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    assert_eq!(
        load_segments(&elf, &mut dest, SEG_A).unwrap_err(),
        BootError::SegmentNotInBuffer
    );
    assert!(dest.iter().all(|byte| *byte == SENTINEL));

    let mut image = base_image(2);
    put_phdr(
        &mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, MEMS_SMALL, MEMS_SMALL,
    );
    put_phdr(
        &mut image, 1, PT_LOAD, PAYLOAD_AT, SEG_A, MEMS_SMALL, MEMS_SMALL,
    );
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; WINDOW_LEN];
    assert_eq!(
        load_segments(&elf, &mut dest, SEG_A).unwrap_err(),
        BootError::SegmentOverlap
    );
    assert!(dest.iter().all(|byte| *byte == SENTINEL));

    let mut image = base_image(2);
    put_phdr(
        &mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, MEMS_SMALL, MEMS_SMALL,
    );
    put_phdr(
        &mut image, 1, PT_LOAD, PAYLOAD_AT, SEG_B, MEMS_SMALL, MEMS_SMALL,
    );
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; WINDOW_LEN];
    let loaded = load_segments(&elf, &mut dest, SEG_A).expect("disjoint segments load");
    assert_eq!(loaded.entry(), KERNEL_ENTRY);
    assert_eq!(loaded.segment_count(), 2);
    assert_eq!(loaded.top(), SEG_B + MEMS_SMALL);
}

#[test]
// CEP:ID: CS-d11
// CEP:WHAT: Pins the exact placement content: file bytes copied byte-for-byte, the zero-filled tail beyond the file size, PT_NULL headers skipped, an empty segment placing nothing, and the top, entry, and count of the result record.
// CEP:WHY: The kernel executes from the placed bytes; a wrong copy or a missed zero fill is a correctness and a security fault (design.md 2.2, CIV-REQ-001/002).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_segment_load_copies_file_bytes_and_zeroes_the_tail.
fn test_segment_load_copies_file_bytes_and_zeroes_the_tail() {
    let mut image = base_image(2);
    put_phdr(
        &mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, FILES_HALF, MEMS_SPAN,
    );
    put_phdr(&mut image, 1, PT_NULL, 0, SEG_C, 0, 0);
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; MEMS_SPAN as usize];
    let loaded = load_segments(&elf, &mut dest, SEG_A).expect("segment loads");
    let mut index = 0;
    while index < FILES_HALF as usize {
        assert_eq!(dest[index], PAYLOAD[index], "file byte not copied");
        index += 1;
    }
    while index < MEMS_SPAN as usize {
        assert_eq!(dest[index], 0, "tail byte not zeroed");
        index += 1;
    }
    assert_eq!(loaded.top(), SEG_A + MEMS_SPAN);
    assert_eq!(loaded.segment_count(), 1);

    let mut image = base_image(2);
    put_phdr(&mut image, 0, PT_LOAD, PAYLOAD_AT, SEG_A, 0, 0);
    set_payload(&mut image);
    let elf = ElfImage::new(&image).expect("empty segment validates");
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    let loaded = load_segments(&elf, &mut dest, SEG_A).expect("empty segment loads");
    assert_eq!(loaded.top(), SEG_A);
    assert_eq!(loaded.segment_count(), 1);
    assert!(dest.iter().all(|byte| *byte == SENTINEL));
}

#[test]
// CEP:ID: CS-d12
// CEP:WHAT: Rejects misaligned relocation targets and targets outside the loaded image (below the base, past the segment, past the buffer), and proves the batch is atomic: a valid entry followed by an invalid one leaves the destination byte-identical.
// CEP:WHY: A half-applied relocation batch leaves the kernel jumping through half-fixed pointers; all-or-nothing is the relocation contract (design.md 2.2, 13.3; CIV-REQ-001/002, threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts cargo test; no state escapes the harness.
// CEP:ASSUMES: Host test target; the loaded destination is a test-side allocation.
// CEP:COST: offline test execution; snapshot comparison per rejection.
// CEP:EVIDENCE: cargo test -p civ-boot test_relocation_rejects_misaligned_outside_and_stays_atomic.
fn test_relocation_rejects_misaligned_outside_and_stays_atomic() {
    let image = one_segment_image(SEG_A, MEMS_FULL);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    load_segments(&elf, &mut dest, SEG_A).expect("segment loads");
    let before = dest.clone();

    let misaligned = [RelocEntry {
        target: SEG_A + MISALIGN_BUMP,
        addend: 0,
    }];
    assert_eq!(
        apply_relocations(&elf, &mut dest, SEG_A, 0, &misaligned).unwrap_err(),
        BootError::RelocMisaligned
    );
    assert_eq!(dest, before);

    let past_segment = [RelocEntry {
        target: SEG_A + MEMS_FULL,
        addend: 0,
    }];
    assert_eq!(
        apply_relocations(&elf, &mut dest, SEG_A, 0, &past_segment).unwrap_err(),
        BootError::RelocOutsideSegment
    );
    assert_eq!(dest, before);

    let below_base = [RelocEntry {
        target: SEG_A - RELOC_SLOT,
        addend: 0,
    }];
    assert_eq!(
        apply_relocations(&elf, &mut dest, SEG_A, 0, &below_base).unwrap_err(),
        BootError::RelocOutsideSegment
    );
    assert_eq!(dest, before);

    let next_page = [RelocEntry {
        target: SEG_B,
        addend: 0,
    }];
    assert_eq!(
        apply_relocations(&elf, &mut dest, SEG_A, 0, &next_page).unwrap_err(),
        BootError::RelocOutsideSegment
    );
    assert_eq!(dest, before);

    let mixed = [
        RelocEntry {
            target: SEG_A,
            addend: 0,
        },
        RelocEntry {
            target: SEG_A + MISALIGN_BUMP,
            addend: 0,
        },
    ];
    assert_eq!(
        apply_relocations(&elf, &mut dest, SEG_A, 0, &mixed).unwrap_err(),
        BootError::RelocMisaligned
    );
    assert_eq!(dest, before);
}

#[test]
// CEP:ID: CS-d13
// CEP:WHAT: Pins the exact relocation write: each slot receives the little-endian wrapping sum of delta and addend (including the wrap at the u64 boundary), later entries win on a shared target, distinct slots are all written, an empty batch succeeds, and a zero delta stores the addend.
// CEP:WHY: The relocated kernel's pointers must be exactly base plus addend with defined wrap behavior (design.md 2.2 relocation processor; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_relocation_applies_wrapping_delta_in_order.
fn test_relocation_applies_wrapping_delta_in_order() {
    let image = one_segment_image(SEG_A, MEMS_FULL);
    let elf = ElfImage::new(&image).expect("image validates");
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    load_segments(&elf, &mut dest, SEG_A).expect("segment loads");

    let empty: [RelocEntry; 0] = [];
    let after_load = dest.clone();
    assert!(apply_relocations(&elf, &mut dest, SEG_A, 0, &empty).is_ok());
    assert_eq!(dest, after_load, "an empty batch must not write");

    let wrap_delta = u64::MAX - KERNEL_ENTRY;
    let wrap_addend = KERNEL_ENTRY + 1;
    let entries = [RelocEntry {
        target: SEG_A,
        addend: wrap_addend,
    }];
    assert!(apply_relocations(&elf, &mut dest, SEG_A, wrap_delta, &entries).is_ok());
    assert_eq!(dest[0], 0);
    assert!(dest[..RELOC_SLOT as usize].iter().all(|byte| *byte == 0));
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    load_segments(&elf, &mut dest, SEG_A).expect("segment loads");
    let shared = [
        RelocEntry {
            target: SEG_A,
            addend: 1,
        },
        RelocEntry {
            target: SEG_A,
            addend: 2,
        },
    ];
    assert!(apply_relocations(&elf, &mut dest, SEG_A, 0, &shared).is_ok());
    assert_eq!(dest[0], 2, "later entry must win the shared slot");
    assert_eq!(
        dest[1], 0,
        "the winner slot byte above the low byte stays zero"
    );

    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    load_segments(&elf, &mut dest, SEG_A).expect("segment loads");
    let distinct = [
        RelocEntry {
            target: SEG_A,
            addend: ADDEND_FIRST,
        },
        RelocEntry {
            target: SEG_A + RELOC_SLOT,
            addend: ADDEND_SECOND,
        },
    ];
    assert!(apply_relocations(&elf, &mut dest, SEG_A, 0, &distinct).is_ok());
    assert_eq!(dest[0], ADDEND_FIRST as u8);
    assert_eq!(dest[RELOC_SLOT as usize], ADDEND_SECOND as u8);
    assert!(dest[RELOC_SLOT as usize + 1..]
        .iter()
        .all(|byte| *byte == 0));
}
