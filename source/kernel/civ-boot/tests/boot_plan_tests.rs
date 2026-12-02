// CEP:FILE: source/kernel/civ-boot/tests/boot_plan_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the bootloader model's handoff side: page-plan canonicality, alignment, write-execute, and overlap rejection with an identity-layout happy path, boot-info structure faults with exact reject-classification order, and the full error display table with the middle-path end-to-end flow; the ELF, segment, and relocation scenarios live in tests/boot_tests.rs.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 2.2, 2.3, and 13.3 make the W^X discipline, the mapping plan, and the memory-map handoff the properties kernel initialization must see pinned before it trusts the boot path (CIV-REQ-001/002/003/012; threat model TM-1 firmware memory map, TM-2 caller intents).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for image and destination buffers, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); the largest scenario builds a sixteen-byte destination window.
// CEP:EVIDENCE: cargo test -p civ-boot output.
// CEP:SECURITY: Scenarios model adversarial firmware and callers: write-and-execute intents, overlapping mappings, ranges crossing the canonical hole, misaligned addresses, lengths, and physical addresses, overlapping usable regions, wrapping region ends, and unclassified firmware tags (threat model TM-1, TM-2).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-boot PagePlan, BootInfo, RegionKind, BootError taxonomy
// CEP:TEST-QUOTA: 4 scenarios in this file; the crate's 10 live across boot_tests.rs and boot_plan_tests.rs; Kani bounded proofs per the proofs*.rs modules (5 harnesses)
// CEP:TEST-DISTRIBUTION: 3 worst-case/adversarial plus the crate's 1 middle scenario (the end-to-end flow embedded in the taxonomy scenario)
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-boot output

//! Adversarial tests for the bootloader model's page plan, memory-map
//! handoff, and error taxonomy.

use civ_boot::elf::{
    ElfImage, EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ELF_HEADER_SIZE, ELF_MAGIC, EM_X86_64,
    ET_EXEC, E_ENTRY_OFF, E_MACHINE_OFF, E_PHNUM_OFF, E_PHOFF_OFF, E_TYPE_OFF, PHENT_SIZE, PT_LOAD,
    P_FILESZ_OFF, P_MEMSZ_OFF, P_OFFSET_OFF, P_TYPE_OFF, P_VADDR_OFF,
};
use civ_boot::page_build::{MapIntent, MapPerms, PagePlan, PAGE_SIZE};
use civ_boot::segment::load_segments;
use civ_boot::{is_canonical, BootError, BootInfo, RawRegion, RegionKind};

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
/// Payload bytes copied by the end-to-end scenario.
const PAYLOAD: [u8; TEST_PAYLOAD_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];
/// Memory size of the full sixteen-byte window.
const MEMS_FULL: u64 = 16;
/// One-past-a-page target used as a misalignment witness.
const MISALIGN_BUMP: u64 = 4;
/// Non-canonical address at the start of the canonical hole.
const HOLE_START: u64 = 1u64 << 47;
/// Highest canonical page address.
const TOP_PAGE: u64 = u64::MAX - (PAGE_SIZE - 1);
/// One page of bytes.
const ONE_PAGE: u64 = PAGE_SIZE;
/// Two pages of bytes.
const TWO_PAGES: u64 = PAGE_SIZE * 2;
/// Display-table entry count (the whole error taxonomy).
const DISPLAY_COUNT: usize = 27;
/// Bits per byte for the test field writers.
const TEST_BITS: usize = 8;

/// Builds a test image with a valid ELF64 identity header and space
/// for two program headers plus payload.
// CEP:WHAT: Builds the valid-identity test image skeleton.
// CEP:WHY: The end-to-end scenario needs one shared valid header so the flow under test is the only difference from the fault scenarios in boot_tests.rs.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(TEST_IMAGE_LEN) per call; test-side only.
// CEP:EVIDENCE: image construction in the taxonomy scenario.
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
// CEP:EVIDENCE: image construction in the taxonomy scenario.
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
// CEP:EVIDENCE: image construction in the taxonomy scenario.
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
// CEP:EVIDENCE: phdr construction in the taxonomy scenario.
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
// CEP:EVIDENCE: image construction in the taxonomy scenario.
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
// CEP:EVIDENCE: phdr construction in the taxonomy scenario.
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
// CEP:WHY: The end-to-end scenario asserts the loaded entry and top; one payload installer keeps the source bytes shared.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The image covers the payload area.
// CEP:COST: O(TEST_PAYLOAD_LEN); test-side only.
// CEP:EVIDENCE: load assertions in the taxonomy scenario.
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
// CEP:WHY: The end-to-end scenario needs a shared valid image so the flow under test is the only difference.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the file size equals the memory size of the segment.
// CEP:COST: O(TEST_IMAGE_LEN); test-side only.
// CEP:EVIDENCE: the taxonomy scenario.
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

/// Build a permission triple.
// CEP:WHAT: Builds a permission record.
// CEP:WHY: Page-plan scenarios read better with a compact constructor.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: none.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: page-plan scenarios.
fn perms(read: bool, write: bool, execute: bool) -> MapPerms {
    MapPerms {
        read,
        write,
        execute,
    }
}

/// Builds an identity mapping intent.
// CEP:WHAT: Builds an identity mapping intent.
// CEP:WHY: The initial map is identity (phys equals vaddr); the constructor keeps scenarios compact.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The intent is identity-mapped.
// CEP:COST: O(1); test-side only.
// CEP:EVIDENCE: page-plan scenarios.
fn identity(vaddr: u64, length: u64, perms: MapPerms) -> MapIntent {
    MapIntent {
        vaddr,
        length,
        phys: vaddr,
        perms,
    }
}

#[test]
// CEP:ID: CS-d14
// CEP:WHAT: Rejects every page-plan fault: non-canonical mapping addresses, ranges crossing the canonical hole, ranges passing the domain top, misaligned vaddr, length, and phys, write-and-execute intents, and overlapping mappings, while an empty mapping overlapping nothing stays valid.
// CEP:WHY: The plan is the authority for what the initial map may make executable (design.md 2.2, 13.3 W^X verifier; CIV-REQ-003): a forged intent list must fail closed at the plan boundary.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_page_plan_rejects_canonical_alignment_wx_and_overlap.
fn test_page_plan_rejects_canonical_alignment_wx_and_overlap() {
    let hole = [identity(HOLE_START, ONE_PAGE, perms(true, true, false))];
    assert_eq!(
        PagePlan::build(&hole).unwrap_err(),
        BootError::MapNotCanonical
    );

    let crossing = [identity(
        HOLE_START - PAGE_SIZE,
        TWO_PAGES,
        perms(true, true, false),
    )];
    assert_eq!(
        PagePlan::build(&crossing).unwrap_err(),
        BootError::MapNotCanonical
    );

    let beyond_top = [identity(TOP_PAGE, TWO_PAGES, perms(true, false, true))];
    assert_eq!(
        PagePlan::build(&beyond_top).unwrap_err(),
        BootError::MapNotCanonical
    );

    let misaligned_addr = [identity(
        SEG_A + MISALIGN_BUMP,
        ONE_PAGE,
        perms(true, true, false),
    )];
    assert_eq!(
        PagePlan::build(&misaligned_addr).unwrap_err(),
        BootError::MapNotAligned
    );

    let misaligned_len = [identity(SEG_A, MISALIGN_BUMP, perms(true, true, false))];
    assert_eq!(
        PagePlan::build(&misaligned_len).unwrap_err(),
        BootError::MapNotAligned
    );

    let misaligned_phys = [MapIntent {
        vaddr: SEG_A,
        length: ONE_PAGE,
        phys: SEG_A + MISALIGN_BUMP,
        perms: perms(true, true, false),
    }];
    assert_eq!(
        PagePlan::build(&misaligned_phys).unwrap_err(),
        BootError::MapNotAligned
    );

    let wx = [identity(SEG_A, ONE_PAGE, perms(true, true, true))];
    assert_eq!(PagePlan::build(&wx).unwrap_err(), BootError::WxViolation);

    let wx_only = [identity(SEG_A, ONE_PAGE, perms(false, true, true))];
    assert_eq!(
        PagePlan::build(&wx_only).unwrap_err(),
        BootError::WxViolation
    );

    let overlap = [
        identity(SEG_A, TWO_PAGES, perms(true, false, true)),
        identity(SEG_B, ONE_PAGE, perms(true, true, false)),
    ];
    assert_eq!(
        PagePlan::build(&overlap).unwrap_err(),
        BootError::MapOverlap
    );

    let touch = [
        identity(SEG_A, 0, perms(true, true, false)),
        identity(SEG_A, ONE_PAGE, perms(true, false, true)),
    ];
    assert!(PagePlan::build(&touch).is_ok());
}

#[test]
// CEP:ID: CS-d15
// CEP:WHAT: Pins the accepted identity layout: a code, data, and read-only mapping with disjoint pages and no write-and-execute intent, the highest canonical page as a full mapping ending exactly at the domain top, exact mapping count, declaration-order accessors, total page sums, and the out-of-range accessor.
// CEP:WHY: The plan the ticketed page-table writer consumes must be exact data (design.md 2.2 initial page-table builder; CEP-124 contract); the happy path embedded here is the writer's input contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; identity physical addresses.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_page_plan_accepts_identity_image_layout.
fn test_page_plan_accepts_identity_image_layout() {
    let code = identity(SEG_A, TWO_PAGES, perms(true, false, true));
    let data = identity(SEG_C, ONE_PAGE, perms(true, true, false));
    let rodata = identity(SEG_C + ONE_PAGE, ONE_PAGE, perms(true, false, false));
    let intents = [code, data, rodata];
    let plan = PagePlan::build(&intents).expect("identity layout must plan");
    assert_eq!(plan.mapping_count(), 3);
    assert_eq!(plan.mapping(0), Some(code));
    assert_eq!(plan.mapping(1), Some(data));
    assert_eq!(plan.mapping(2), Some(rodata));
    assert_eq!(plan.mapping(3), None);
    assert_eq!(plan.total_pages(), 4);
    assert!(is_canonical(plan.mapping(1).expect("data resolves").vaddr));

    let high = [identity(TOP_PAGE, ONE_PAGE, perms(true, false, true))];
    let plan = PagePlan::build(&high).expect("top page must plan");
    assert_eq!(plan.total_pages(), 1);

    let empty = [identity(SEG_C, 0, perms(true, true, false))];
    let plan = PagePlan::build(&empty).expect("empty mapping must plan");
    assert_eq!(plan.total_pages(), 0);
}

#[test]
// CEP:ID: CS-d16
// CEP:WHAT: Rejects boot-info faults (empty map, zero entry, base-plus-length overflow, unclassified kind tags, overlapping usable regions) with the exact first-failing variant in the documented check order, while usable regions covering reserved regions stay valid.
// CEP:WHY: The memory-map handoff is the kernel's first memory authority (design.md 2.1, 2.2; CIV-REQ-012, threat model TM-1): a hostile region list must fail closed with the deterministic first failure.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_boot_info_rejects_empty_entry_overflow_kind_and_usable_overlap.
fn test_boot_info_rejects_empty_entry_overflow_kind_and_usable_overlap() {
    let empty: [RawRegion; 0] = [];
    assert_eq!(
        BootInfo::new(&empty, KERNEL_ENTRY).unwrap_err(),
        BootError::EmptyMemoryMap
    );

    let regions = [RawRegion {
        base: 0,
        length: ONE_PAGE,
        kind: RegionKind::Usable.tag(),
    }];
    assert_eq!(
        BootInfo::new(&regions, 0).unwrap_err(),
        BootError::ZeroEntry
    );

    let overflow = [RawRegion {
        base: u64::MAX,
        length: 1,
        kind: RegionKind::Usable.tag(),
    }];
    assert_eq!(
        BootInfo::new(&overflow, KERNEL_ENTRY).unwrap_err(),
        BootError::RegionOverflow
    );

    let unknown_low = [RawRegion {
        base: 0,
        length: ONE_PAGE,
        kind: 0,
    }];
    assert_eq!(
        BootInfo::new(&unknown_low, KERNEL_ENTRY).unwrap_err(),
        BootError::UnknownRegionKind
    );

    let unknown_high = [RawRegion {
        base: 0,
        length: ONE_PAGE,
        kind: RegionKind::AcpiReclaim.tag() + 1,
    }];
    assert_eq!(
        BootInfo::new(&unknown_high, KERNEL_ENTRY).unwrap_err(),
        BootError::UnknownRegionKind
    );

    let overlapping = [
        RawRegion {
            base: 0,
            length: TWO_PAGES,
            kind: RegionKind::Usable.tag(),
        },
        RawRegion {
            base: SEG_A,
            length: ONE_PAGE,
            kind: RegionKind::Usable.tag(),
        },
    ];
    assert_eq!(
        BootInfo::new(&overlapping, KERNEL_ENTRY).unwrap_err(),
        BootError::RegionOverlap
    );

    let covering = [
        RawRegion {
            base: 0,
            length: TWO_PAGES,
            kind: RegionKind::Reserved.tag(),
        },
        RawRegion {
            base: SEG_A,
            length: ONE_PAGE,
            kind: RegionKind::Usable.tag(),
        },
    ];
    assert!(BootInfo::new(&covering, KERNEL_ENTRY).is_ok());

    let overflow_first = [RawRegion {
        base: u64::MAX,
        length: 1,
        kind: 0,
    }];
    assert_eq!(
        BootInfo::new(&overflow_first, KERNEL_ENTRY).unwrap_err(),
        BootError::RegionOverflow
    );

    let ordered = [
        RawRegion {
            base: 0,
            length: 1,
            kind: RegionKind::AcpiReclaim.tag() + 1,
        },
        RawRegion {
            base: u64::MAX,
            length: 1,
            kind: RegionKind::Usable.tag(),
        },
    ];
    assert_eq!(
        BootInfo::new(&ordered, KERNEL_ENTRY).unwrap_err(),
        BootError::UnknownRegionKind
    );

    let entry_first = [RawRegion {
        base: u64::MAX,
        length: 1,
        kind: 0,
    }];
    assert_eq!(
        BootInfo::new(&entry_first, 0).unwrap_err(),
        BootError::ZeroEntry
    );
}

#[test]
// CEP:ID: CS-d17
// CEP:WHAT: Pins every error variant's display string and the middle-path end-to-end flow: a minimal single-segment image loads into a small window, a classified disjoint three-region map hands off with exact usable accounting, and the region kinds round-trip their tags.
// CEP:WHY: The error taxonomy is the boot diagnostic surface (standards Law 8: no stale documentation; design.md 2.2 boot error handler), and the middle path proves the composed happy flow the kernel initialization will drive.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-boot test_taxonomy_display_pins_every_variant.
fn test_taxonomy_display_pins_every_variant() {
    let table: [(BootError, &str); DISPLAY_COUNT] = [
        (
            BootError::HeaderOutOfBounds,
            "image is shorter than the ELF64 header",
        ),
        (BootError::BadMagic, "ELF magic bytes mismatch"),
        (BootError::BadClass, "ELF class is not ELF64"),
        (BootError::BadEndian, "ELF byte order is not little-endian"),
        (BootError::BadType, "ELF type is not ET_EXEC"),
        (BootError::BadMachine, "ELF machine is not x86-64"),
        (BootError::ZeroEntry, "entry point address is zero"),
        (BootError::NoProgramHeaders, "program header count is zero"),
        (
            BootError::PhdrOutOfBounds,
            "program header table is not contained in the image",
        ),
        (
            BootError::BadSegmentType,
            "program header type is neither PT_LOAD nor PT_NULL",
        ),
        (BootError::NoLoadSegments, "image has no PT_LOAD segment"),
        (
            BootError::FileszExceedsMemsz,
            "segment file size exceeds its memory size",
        ),
        (
            BootError::SegmentNotInImage,
            "segment file bytes are not contained in the image",
        ),
        (
            BootError::VaddrNotCanonical,
            "segment virtual address is not canonical",
        ),
        (
            BootError::VaddrNotAligned,
            "segment virtual address is not page aligned",
        ),
        (
            BootError::SegmentNotInBuffer,
            "segment does not fit the destination buffer",
        ),
        (
            BootError::SegmentOverlap,
            "two load segments target overlapping memory",
        ),
        (
            BootError::RelocMisaligned,
            "relocation target is not eight-byte aligned",
        ),
        (
            BootError::RelocOutsideSegment,
            "relocation target is outside the loaded image",
        ),
        (
            BootError::MapNotCanonical,
            "mapping range is not fully canonical",
        ),
        (
            BootError::MapNotAligned,
            "mapping address or length is not page aligned",
        ),
        (
            BootError::MapOverlap,
            "two mappings cover overlapping virtual memory",
        ),
        (
            BootError::WxViolation,
            "mapping is both writable and executable",
        ),
        (BootError::EmptyMemoryMap, "memory map has no regions"),
        (
            BootError::RegionOverflow,
            "memory region base plus length overflows",
        ),
        (
            BootError::RegionOverlap,
            "two usable memory regions overlap",
        ),
        (
            BootError::UnknownRegionKind,
            "memory region kind tag is not classified",
        ),
    ];
    let mut index = 0;
    while index < DISPLAY_COUNT {
        assert_eq!(
            table[index].0.to_string(),
            table[index].1,
            "display string drifted for the taxonomy"
        );
        index += 1;
    }

    let image = one_segment_image(SEG_A, MEMS_FULL);
    let elf = ElfImage::new(&image).expect("minimal image validates");
    assert_eq!(elf.load_segment_count(), 1);
    let mut dest = vec![SENTINEL; MEMS_FULL as usize];
    let loaded = load_segments(&elf, &mut dest, SEG_A).expect("minimal segment loads");
    assert_eq!(loaded.entry(), KERNEL_ENTRY);
    assert_eq!(loaded.top(), SEG_A + MEMS_FULL);

    let regions = [
        RawRegion {
            base: 0,
            length: ONE_PAGE,
            kind: RegionKind::Usable.tag(),
        },
        RawRegion {
            base: SEG_A,
            length: TWO_PAGES,
            kind: RegionKind::Kernel.tag(),
        },
        RawRegion {
            base: SEG_C,
            length: ONE_PAGE,
            kind: RegionKind::AcpiReclaim.tag(),
        },
    ];
    let info = BootInfo::new(&regions, loaded.entry()).expect("disjoint map hands off");
    assert_eq!(info.region_count(), 3);
    assert_eq!(info.usable_count(), 1);
    assert_eq!(info.usable_bytes(), ONE_PAGE);
    assert_eq!(info.region_kind(0), Some(RegionKind::Usable));
    assert_eq!(info.region_kind(1), Some(RegionKind::Kernel));
    assert_eq!(info.region_kind(2), Some(RegionKind::AcpiReclaim));
    assert_eq!(info.region_kind(3), None);
    assert_eq!(
        RegionKind::from_tag(RegionKind::Cmdline.tag()),
        Some(RegionKind::Cmdline)
    );
    assert_eq!(
        RegionKind::from_tag(RegionKind::Reserved.tag()),
        Some(RegionKind::Reserved)
    );
}
