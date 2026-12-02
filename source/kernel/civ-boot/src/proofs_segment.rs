// CEP:FILE: source/kernel/civ-boot/src/proofs_segment.rs
// CEP:WHAT: The segment-load transactionality harness for the bootloader model: a valid-by-construction two-segment image with symbolic geometry loads into a sentinel-filled destination window, and the load is all-or-nothing with an exact per-byte content oracle.
// CEP:WHY: design.md 2.2 ELF segment loader and CIV-REQ-001/002 make all-or-nothing placement and byte-exact content mechanical obligations (standards 54.1 FV prime law), discharged against the shipped loader over bounded symbolic segment geometry (threat model TM-1 image-controlled addresses and sizes, TM-2 caller destination window), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: two program headers (the first always PT_LOAD on the first page, the second symbolic in type with the first or second page as its address), file offsets at most the table end, file sizes at most the memory sizes, memory sizes in one..=eight, destination one page plus eight bytes at page base, symbolic payload bytes, one symbolic sentinel byte.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_segment_load_transactional; per-harness logs at integration in verification/evidence/kani/; status per the proof registry.
// CEP:SECURITY: Harnesses model adversarial firmware and caller inputs with kani::any over the declared bounds (security/threat_model.md TM-1, TM-2).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-boot --harness proof_segment_load_transactional
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: segment memory sizes are at most eight bytes over two candidate pages with a two-entry table; multi-page segments and high-half placements are covered by the adversarial unit matrix in tests/boot_tests.rs. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! The segment-load transactionality harness (see `proofs.rs` for the
//! shared harness codecs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::elf::{ElfImage, ELF_HEADER_SIZE, PHENT_SIZE, PT_LOAD};
use crate::page_build::PAGE_SIZE;
use crate::proofs::{put_phdr, stamp_header, PROOF_ENTRY};
use crate::segment::load_segments;

/// Payload bytes after the phdr table in the segment harness image.
pub(crate) const H2_PAYLOAD: usize = 8;
/// Program-header count of the segment harness image.
pub(crate) const H2_PHDR_COUNT: usize = 2;
/// Image length of the segment harness (header, table, payload).
pub(crate) const H2_IMAGE_LEN: usize =
    ELF_HEADER_SIZE + H2_PHDR_COUNT * PHENT_SIZE as usize + H2_PAYLOAD;
/// Highest file offset the segment harness assigns (table end).
pub(crate) const H2_MAX_OFFSET: u64 =
    (ELF_HEADER_SIZE + H2_PHDR_COUNT * PHENT_SIZE as usize) as u64;
/// Largest segment memory size in the segment harness.
pub(crate) const H2_MAX_MEMSZ: u64 = 8;
/// Destination window base of the segment harness (one page above zero).
pub(crate) const H2_DEST_BASE: u64 = PAGE_SIZE;
/// Destination window length of the segment harness (covers both pages).
pub(crate) const H2_DEST_LEN: usize = PAGE_SIZE as usize + H2_MAX_MEMSZ as usize;
/// First load-segment address of the segment harness.
pub(crate) const H2_SEG_A_VADDR: u64 = PAGE_SIZE;
/// Second load-segment address of the segment harness (next page).
pub(crate) const H2_SEG_B_VADDR: u64 = PAGE_SIZE * 2;

/// Harness: segment load transactionality. A valid-by-construction
/// two-segment image (symbolic file offsets, file and memory sizes,
/// second-segment type and page) loads into a sentinel-filled
/// destination window of one page plus eight bytes: the load
/// succeeds exactly when the second segment is absent (PT_NULL) or
/// on the second page (no overlap); on any rejection every
/// destination byte is still the sentinel; on success every byte of
/// both segment ranges is exactly the file copy followed by the
/// zero fill, and the result record (entry, top, segment count) is
/// exact.
// CEP:ID: CS-e02
// CEP:WHAT: Proves the two-pass loader is all-or-nothing (destination untouched on any SegmentOverlap rejection) and exact (per-byte copy and zero-fill oracle, entry, top, and count) over bounded symbolic segment geometry.
// CEP:WHY: Discharges the placement contract (design.md 2.2 ELF segment loader; CIV-REQ-001/002): a hostile or mis-sized image can never leave a partially written destination, and a valid image is placed byte-exactly.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness.
// CEP:ASSUMES: Declared model bound: two program headers (the first always PT_LOAD on the first page, the second symbolic in type with the first or second page as its address), file offsets at most the table end, file sizes at most the memory sizes, memory sizes in one..=eight, destination one page plus eight bytes at page base, symbolic payload bytes, one symbolic sentinel byte.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_segment_load_transactional; log at integration in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(4300)]
fn proof_segment_load_transactional() {
    let mut image = [0u8; H2_IMAGE_LEN];
    stamp_header(
        &mut image,
        PROOF_ENTRY,
        ELF_HEADER_SIZE as u64,
        H2_PHDR_COUNT as u16,
    );
    let a_offset: u64 = kani::any();
    kani::assume(a_offset <= H2_MAX_OFFSET);
    let a_filesz: u64 = kani::any();
    let a_memsz: u64 = kani::any();
    kani::assume(a_memsz >= 1 && a_memsz <= H2_MAX_MEMSZ);
    kani::assume(a_filesz <= a_memsz);
    put_phdr(
        &mut image,
        0,
        PT_LOAD,
        a_offset,
        H2_SEG_A_VADDR,
        a_filesz,
        a_memsz,
    );
    let b_type: u32 = kani::any();
    kani::assume(b_type <= PT_LOAD);
    let b_second_page: bool = kani::any();
    let b_vaddr: u64 = if b_second_page {
        H2_SEG_B_VADDR
    } else {
        H2_SEG_A_VADDR
    };
    let b_offset: u64 = kani::any();
    kani::assume(b_offset <= H2_MAX_OFFSET);
    let b_filesz: u64 = kani::any();
    let b_memsz: u64 = kani::any();
    kani::assume(b_memsz >= 1 && b_memsz <= H2_MAX_MEMSZ);
    kani::assume(b_filesz <= b_memsz);
    put_phdr(&mut image, 1, b_type, b_offset, b_vaddr, b_filesz, b_memsz);
    let mut payload = H2_MAX_OFFSET as usize;
    while payload < H2_IMAGE_LEN {
        image[payload] = kani::any();
        payload += 1;
    }

    let elf = ElfImage::new(&image).expect("harness image is valid by construction");
    let expected_loads: u16 = H2_PHDR_COUNT as u16 - u16::from(b_type != PT_LOAD);
    assert_eq!(
        elf.load_segment_count(),
        expected_loads,
        "load count does not follow the second header type"
    );

    let sentinel: u8 = kani::any();
    let mut dest = [sentinel; H2_DEST_LEN];
    let result = load_segments(&elf, &mut dest, H2_DEST_BASE);

    let b_load = b_type == PT_LOAD;
    let b_overlaps = b_load && !b_second_page;
    let expected_ok = !b_overlaps;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "load acceptance is not the exact overlap iff"
    );

    let b_rel: usize = if b_second_page { PAGE_SIZE as usize } else { 0 };
    let mut position = 0;
    while position < H2_DEST_LEN {
        let mut want = sentinel;
        if position < a_memsz as usize {
            if position < a_filesz as usize {
                want = image[a_offset as usize + position];
            } else {
                want = 0;
            }
        }
        if expected_ok && b_load && position >= b_rel && position - b_rel < b_memsz as usize {
            if position - b_rel < b_filesz as usize {
                want = image[b_offset as usize + (position - b_rel)];
            } else {
                want = 0;
            }
        }
        assert_eq!(dest[position], want, "destination content mismatch");
        position += 1;
    }
    if let Ok(loaded) = result {
        assert_eq!(loaded.entry(), PROOF_ENTRY, "loaded entry mismatch");
        assert_eq!(
            loaded.segment_count(),
            expected_loads,
            "placed count mismatch"
        );
        let a_end = H2_SEG_A_VADDR + a_memsz;
        let expected_top = if b_load {
            a_end.max(b_vaddr + b_memsz)
        } else {
            a_end
        };
        assert_eq!(loaded.top(), expected_top, "loaded top mismatch");
    }
}
