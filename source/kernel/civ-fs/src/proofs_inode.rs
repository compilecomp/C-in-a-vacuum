// CEP:FILE: source/kernel/civ-fs/src/proofs_inode.rs
// CEP:WHAT: Kani bounded model-checking harness proof_inode_extents_validated: a file inode record whose four extent fields and byte size are symbolic inside declared windows is encoded by the shipped codec and re-parsed, asserting acceptance holds exactly when every extent is canonical (a zero length carries a zero block) and in-geometry (data-region start, end within the block count), no two extents overlap, and the size is within the extent capacity, with exact first-failure classification against a reference classifier mirroring the documented check order, and exact round-trip of every field on acceptance.
// CEP:WHY: design.md 6.3 inode format and file extents plus design.md 6.4 malformed-filesystem handling make the extent array the map every read and write trusts, so its validation iff-condition must be mechanical (standards 54.1 FV prime law), discharged against the shipped parser over bounded symbolic records (threat model TM-1), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a geometry of block size 64, block count 16, inode count 4, and a four-record journal (data start 10); a concrete file mode with canonical reserved bytes and a codec-computed checksum (the mode, reserved, and checksum arms are pinned by the unit matrix instead); extent blocks symbolic below 40, extent lengths symbolic below 40, and the size symbolic below 2048.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_inode_extents_validated; log at the central run (verification/evidence/kani/); status per fragments/proofs.json.
// CEP:SECURITY: The harness models the TM-1 malicious storage device directly: the whole extent array and the size field are symbolic.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (central run at integration; logs in verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-fs --harness proof_inode_extents_validated
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped encoder and parser (no abstract model). Bounded: four symbolic extents with blocks and lengths below 40 and a symbolic size below 2048 over one geometry; the unknown-mode, nonzero-reserved, bad-checksum, and free-slot arms are outside the model (the codec produces valid canonical records) and covered by the forged-inode matrix in tests/fs_tests.rs; unbounded universality is not claimed.
// CEP:FV-AXIOMS: none
//! Kani harness: inode extent validation exactness.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::FsError;
use crate::inode::{Extent, Inode, EXTENTS_PER_INODE, INODE_DISK_SIZE, INODE_MODE_FILE};
use crate::superblock::{geometry_from_parts, JOURNAL_FIXED_START};

/// Block size of the proof geometry in bytes.
pub(crate) const PROOF_INODE_BLOCK_SIZE: u16 = 64;
/// Journal length in blocks of the proof geometry.
pub(crate) const PROOF_INODE_JOURNAL_BLOCKS: u32 = 4;
/// Inode count of the proof geometry.
pub(crate) const PROOF_INODE_INODES: u32 = 4;
/// Block count of the proof geometry.
pub(crate) const PROOF_INODE_BLOCK_COUNT: u32 = 16;
/// Exclusive bound of the symbolic extent block field.
pub(crate) const PROOF_INODE_BLOCK_WINDOW: u32 = 40;
/// Exclusive bound of the symbolic extent length field.
pub(crate) const PROOF_INODE_LEN_WINDOW: u16 = 40;
/// Inclusive bound of the symbolic size field.
pub(crate) const PROOF_INODE_SIZE_WINDOW: u32 = 2048;

// CEP:ID: CS-e29
// CEP:WHAT: Proves the inode parser accepts a file record exactly when every extent is canonical and inside the data geometry, no two extents overlap, and the size is within the extent capacity, with exact first-failure classification and exact field round-trip over bounded symbolic extent arrays and sizes.
// CEP:WHY: Discharges the inode-format validation contract of design.md 6.3 and the malformed-filesystem contract of design.md 6.4 over bounded symbolic device bytes (threat model TM-1): no forged extent list can reach the I/O paths.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness itself.
// CEP:ASSUMES: Declared model bound: four symbolic extents with blocks below 40 and lengths below 40, a symbolic size below 2048, one proof geometry (block size 64, block count 16, data start 10), and a codec-valid record (mode, reserved bytes, and checksum are canonical by construction).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_inode_extents_validated; registered as fragments/proofs.json entry CS-e29.
// CEP:SECURITY: Models the malicious storage device (TM-1): the whole extent array and size field are symbolic within the declared windows.
#[kani::proof]
#[kani::unwind(48)]
fn proof_inode_extents_validated() {
    let geometry = geometry_from_parts(
        PROOF_INODE_BLOCK_SIZE,
        PROOF_INODE_BLOCK_COUNT,
        PROOF_INODE_INODES,
        JOURNAL_FIXED_START,
        PROOF_INODE_JOURNAL_BLOCKS,
    )
    .unwrap();
    let size: u32 = kani::any();
    kani::assume(size <= PROOF_INODE_SIZE_WINDOW);
    let mut extents = [Extent { block: 0, len: 0 }; EXTENTS_PER_INODE];
    for slot in 0..EXTENTS_PER_INODE {
        let block: u32 = kani::any();
        let len: u16 = kani::any();
        kani::assume(block < PROOF_INODE_BLOCK_WINDOW);
        kani::assume(len < PROOF_INODE_LEN_WINDOW);
        extents[slot] = Extent { block, len };
    }
    let candidate = Inode {
        mode: INODE_MODE_FILE,
        size,
        extents,
    };
    let mut record = [0; INODE_DISK_SIZE];
    candidate.encode(&mut record).unwrap();
    let capacity = |list: [Extent; EXTENTS_PER_INODE]| -> u64 {
        let mut total: u64 = 0;
        for extent in list {
            total += extent.len as u64;
        }
        total * geometry.block_size as u64
    };
    let overlap = |left: Extent, right: Extent| -> bool {
        if left.len == 0 || right.len == 0 {
            return false;
        }
        let left_end = left.block as u64 + left.len as u64;
        let right_end = right.block as u64 + right.len as u64;
        (left.block as u64) < right_end && (right.block as u64) < left_end
    };
    let classify = |list: [Extent; EXTENTS_PER_INODE], file_size: u32| -> Result<(), FsError> {
        for extent in list {
            if extent.len == 0 && extent.block != 0 {
                return Err(FsError::GeometryInconsistent);
            }
            if extent.len > 0 && extent.block < geometry.data_start {
                return Err(FsError::ExtentOutOfRange);
            }
            if extent.len > 0
                && extent.block as u64 + extent.len as u64 > geometry.block_count as u64
            {
                return Err(FsError::ExtentOutOfRange);
            }
        }
        for left in 0..EXTENTS_PER_INODE {
            for right in (left + 1)..EXTENTS_PER_INODE {
                if overlap(list[left], list[right]) {
                    return Err(FsError::ExtentOverlap);
                }
            }
        }
        if file_size as u64 > capacity(list) {
            return Err(FsError::SizeExceedsCapacity);
        }
        Ok(())
    };
    let expected = classify(extents, size);
    let outcome = Inode::parse(&record, &geometry);
    let accepted = matches!(outcome, Ok(_));
    let reference_accepted = matches!(expected, Ok(()));
    assert!(
        accepted == reference_accepted,
        "acceptance must hold exactly when extents are canonical and in geometry, non-overlapping, and the size is within capacity"
    );
    if accepted {
        let parsed = outcome.unwrap();
        assert_eq!(parsed.mode, INODE_MODE_FILE, "round-trip changed the mode");
        assert_eq!(parsed.size, size, "round-trip changed the size");
        assert_eq!(
            parsed.extents, extents,
            "round-trip changed the extent array"
        );
    } else {
        assert_eq!(
            outcome.unwrap_err(),
            expected.unwrap_err(),
            "first-failure classification must be exact"
        );
    }
}
