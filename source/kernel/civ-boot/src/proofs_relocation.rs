// CEP:FILE: source/kernel/civ-boot/src/proofs_relocation.rs
// CEP:WHAT: The relocation batch transactionality harness for the bootloader model: a loaded one-segment image receives a two-entry R_X86_64_RELATIVE batch with targets from a five-value menu, and the batch is all-or-nothing with an exact wrapping-sum byte oracle.
// CEP:WHY: design.md 2.2 relocation processor and 13.3 relocation verifier make pre-write validation, batch atomicity, and exact wrapping arithmetic mechanical obligations (standards 54.1 FV prime law), discharged against the shipped processor over bounded symbolic entries (threat model TM-1 image-controlled targets, TM-2 caller-built entries), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: one PT_LOAD segment at the page base with memory size eight or sixteen, file sizes at most the memory size, file offsets at most the table end, two relocation entries whose targets come from the five-value menu, fully symbolic addends, delta, and sentinel, a sixteen-byte destination, symbolic payload bytes.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_relocation_batch_transactional; per-harness logs at integration in verification/evidence/kani/; status per the proof registry.
// CEP:SECURITY: Harnesses model adversarial firmware and caller inputs with kani::any over the declared bounds (security/threat_model.md TM-1, TM-2).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-boot --harness proof_relocation_batch_transactional
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: relocation targets come from a five-value menu over one small segment; larger batches, multiple segments, and non-identity load deltas beyond the symbolic one are covered by the adversarial unit matrix in tests/boot_tests.rs. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! The relocation batch transactionality harness (see `proofs.rs` for
//! the shared harness codecs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::elf::{ElfImage, ELF_HEADER_SIZE, PHENT_SIZE, PT_LOAD};
use crate::page_build::PAGE_SIZE;
use crate::proofs::{put_phdr, stamp_header, ORACLE_BITS, PROOF_ENTRY};
use crate::relocate::{apply_relocations, RelocEntry, RELOC_SLOT};
use crate::segment::load_segments;

/// Payload bytes in the relocation harness image.
pub(crate) const H3_PAYLOAD: usize = 8;
/// Program-header count of the relocation harness image.
pub(crate) const H3_PHDR_COUNT: usize = 1;
/// Image length of the relocation harness.
pub(crate) const H3_IMAGE_LEN: usize =
    ELF_HEADER_SIZE + H3_PHDR_COUNT * PHENT_SIZE as usize + H3_PAYLOAD;
/// Highest file offset the relocation harness assigns (table end).
pub(crate) const H3_MAX_OFFSET: u64 =
    (ELF_HEADER_SIZE + H3_PHDR_COUNT * PHENT_SIZE as usize) as u64;
/// Smallest segment memory size in the relocation harness.
pub(crate) const H3_MIN_MEMSZ: u64 = RELOC_SLOT;
/// Largest segment memory size in the relocation harness.
pub(crate) const H3_MAX_MEMSZ: u64 = 16;
/// Destination window base of the relocation harness.
pub(crate) const H3_DEST_BASE: u64 = PAGE_SIZE;
/// Destination window length of the relocation harness.
pub(crate) const H3_DEST_LEN: usize = H3_MAX_MEMSZ as usize;
/// Relocation entry count of the relocation harness.
pub(crate) const H3_ENTRY_COUNT: usize = 2;
/// Target menu size of the relocation harness.
pub(crate) const H3_TARGET_COUNT: usize = 5;
/// Relocation target menu: page start, aligned interior, misaligned,
/// one-past-segment, and next page.
pub(crate) const H3_TARGETS: [u64; H3_TARGET_COUNT] = [
    PAGE_SIZE,
    PAGE_SIZE + RELOC_SLOT,
    PAGE_SIZE + 4,
    PAGE_SIZE + H3_MAX_MEMSZ,
    PAGE_SIZE * 2,
];

// CEP:WHAT: Oracle relocation-slot writer for the relocation harness's expected-content array.
// CEP:WHY: The exactness oracle must produce the expected bytes independently of the shipped writer (write_u64_le is the code under proof); a local eight-byte loop writer keeps the oracle self-contained (standards 54.4).
// CEP:STATUS: complete
// CEP:FAILURE: none; the target menu and destination size are harness constants with containment by construction.
// CEP:ASSUMES: The slot at (target - H3_DEST_BASE) plus eight bytes lies inside the expected array.
// CEP:COST: O(1); an eight-iteration loop.
// CEP:EVIDENCE: proof_relocation_batch_transactional.
fn h3_write_slot(dest: &mut [u8], target: u64, value: u64) {
    let at = (target - H3_DEST_BASE) as usize;
    let mut index = 0;
    while index < 8 {
        let shift = index * ORACLE_BITS;
        dest[at + index] = (value >> shift) as u8;
        index += 1;
    }
}

/// Harness: relocation batch transactionality. A one-segment image
/// with memory size eight or sixteen is loaded into a sixteen-byte
/// destination, then a batch of two symbolic entries from the target
/// menu is applied: the batch succeeds exactly when both targets
/// are eight-byte aligned, inside the segment, and inside the
/// destination window; on any rejection the destination is
/// byte-identical to the post-load snapshot; on success each slot
/// holds exactly the little-endian `delta.wrapping_add(addend)` of
/// its entry, with later entries winning in order.
// CEP:ID: CS-e03
// CEP:WHAT: Proves the relocation batch is all-or-nothing (untouched on any misaligned or outside rejection) and exact (independent wrapping-sum byte oracle, entry order) over bounded symbolic entries.
// CEP:WHY: Discharges the relocation contract (design.md 2.2 relocation processor, 13.3 relocation verifier; CIV-REQ-001/002): a forged entry cannot escape the loaded image or half-apply a batch, and the wrapping arithmetic is exact at the u64 boundary.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness.
// CEP:ASSUMES: Declared model bound: one PT_LOAD segment at the page base with memory size eight or sixteen, file sizes at most the memory size, file offsets at most the table end, two relocation entries whose targets come from the five-value menu, fully symbolic addends, delta, and sentinel, a sixteen-byte destination, symbolic payload bytes.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_relocation_batch_transactional; log at integration in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(128)]
fn proof_relocation_batch_transactional() {
    let mut image = [0u8; H3_IMAGE_LEN];
    stamp_header(
        &mut image,
        PROOF_ENTRY,
        ELF_HEADER_SIZE as u64,
        H3_PHDR_COUNT as u16,
    );
    let filesz: u64 = kani::any();
    let memsz: u64 = kani::any();
    kani::assume(memsz >= H3_MIN_MEMSZ && memsz <= H3_MAX_MEMSZ);
    kani::assume(filesz <= memsz);
    let offset: u64 = kani::any();
    kani::assume(offset <= H3_MAX_OFFSET);
    kani::assume(offset + filesz <= H3_IMAGE_LEN as u64);
    put_phdr(&mut image, 0, PT_LOAD, offset, PAGE_SIZE, filesz, memsz);
    let mut payload = H3_MAX_OFFSET as usize;
    while payload < H3_IMAGE_LEN {
        image[payload] = kani::any();
        payload += 1;
    }

    let elf = ElfImage::new(&image).expect("harness image is valid by construction");
    let sentinel: u8 = kani::any();
    let mut dest = [sentinel; H3_DEST_LEN];
    let loaded = load_segments(&elf, &mut dest, H3_DEST_BASE)
        .expect("harness segment fits the destination by construction");
    assert_eq!(loaded.top(), PAGE_SIZE + memsz, "loaded top mismatch");
    let after_load = dest;

    let t0_slot: usize = kani::any();
    kani::assume(t0_slot < H3_TARGET_COUNT);
    let t1_slot: usize = kani::any();
    kani::assume(t1_slot < H3_TARGET_COUNT);
    let target0 = H3_TARGETS[t0_slot];
    let target1 = H3_TARGETS[t1_slot];
    let addend0: u64 = kani::any();
    let addend1: u64 = kani::any();
    let delta: u64 = kani::any();
    let entries = [
        RelocEntry {
            target: target0,
            addend: addend0,
        },
        RelocEntry {
            target: target1,
            addend: addend1,
        },
    ];
    let result = apply_relocations(&elf, &mut dest, H3_DEST_BASE, delta, &entries);

    let valid0 = target0 % RELOC_SLOT == 0
        && target0 >= PAGE_SIZE
        && target0 - PAGE_SIZE + RELOC_SLOT <= memsz
        && target0 - H3_DEST_BASE + RELOC_SLOT <= H3_DEST_LEN as u64;
    let valid1 = target1 % RELOC_SLOT == 0
        && target1 >= PAGE_SIZE
        && target1 - PAGE_SIZE + RELOC_SLOT <= memsz
        && target1 - H3_DEST_BASE + RELOC_SLOT <= H3_DEST_LEN as u64;
    let expected_ok = valid0 && valid1;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "relocation acceptance is not the exact iff"
    );

    let mut expected = after_load;
    if expected_ok {
        let value0 = delta.wrapping_add(addend0);
        h3_write_slot(&mut expected, target0, value0);
        let value1 = delta.wrapping_add(addend1);
        h3_write_slot(&mut expected, target1, value1);
    }
    let mut position = 0;
    while position < H3_DEST_LEN {
        assert_eq!(
            dest[position], expected[position],
            "relocation content mismatch"
        );
        position += 1;
    }
}
