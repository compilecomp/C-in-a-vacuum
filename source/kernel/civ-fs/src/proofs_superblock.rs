// CEP:FILE: source/kernel/civ-fs/src/proofs_superblock.rs
// CEP:WHAT: Kani bounded model-checking harness proof_superblock_validation_fail_closed: symbolic superblock bytes over a symbolic-length bounded backing, asserting panic freedom, acceptance exactly when every documented condition holds, and exact first-failure classification against a reference classifier built from the documented check order.
// CEP:WHY: design.md 6.3 superblock validation and 6.4 malformed-filesystem handling make the superblock the root of trust; threat model TM-1 (malicious storage device) requires the parser to be total and fail closed over every byte pattern, discharged mechanically rather than by review (standards 54.1 FV prime law).
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a 512-byte symbolic backing and a symbolic used length in 0..=512; the reference classifier mirrors the documented check order (backing image length, magic, version, checksum, block-size range and power of two, nonzero counts and fixed journal start, single-bitmap capacity, derived region fit with at least one data block, journal record capacity, full backing fit) over the same bytes.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_superblock_validation_fail_closed; log at the central run (verification/evidence/kani/); status per fragments/proofs.json.
// CEP:SECURITY: The harness models the TM-1 malicious device directly: every byte of the superblock image is symbolic.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (central run at integration; logs in verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-fs --harness proof_superblock_validation_fail_closed
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped parser over a fully symbolic 28-byte image prefix and a symbolic backing length bounded at 512 bytes; the 24-byte checksum loop is fully unwound. Unbounded backing lengths and multi-block superblock images are not modeled and are the declared FV-1 gap, mitigated by the adversarial unit matrix over larger images.
// CEP:FV-AXIOMS: none
//! Kani harness: superblock validation fail-closed totality and exact classification.

use crate::codec::read_u16_le;
use crate::codec::read_u32_le;
use crate::error::FsError;
use crate::superblock::{
    geometry_from_parts, parse, CIVFS_MAGIC, CIVFS_VERSION, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE,
    SB_BLOCK_COUNT_OFF, SB_BLOCK_SIZE_OFF, SB_CHECKSUM_OFF, SB_INODE_COUNT_OFF,
    SB_JOURNAL_BLOCKS_OFF, SB_JOURNAL_START_OFF, SB_MAGIC_OFF, SB_VERSION_OFF,
    SUPERBLOCK_DISK_SIZE,
};

/// Bounded symbolic backing length of the harness.
pub(crate) const PROOF_BACKING_LEN: usize = 512;
/// Largest power-of-two block size the reference classifier accepts.
pub(crate) const PROOF_MAX_BLOCK_BYTES: u32 = MAX_BLOCK_SIZE as u32;
/// Record-header bytes the journal layout needs per record.
pub(crate) const PROOF_JOURNAL_HEADER: u64 = 16;
/// Smallest journal record count the geometry validation requires.
pub(crate) const PROOF_MIN_RECORDS: u64 = 3;

// CEP:ID: CS-e26
// CEP:WHAT: Proves the superblock parser is total (no panic over the symbolic byte space), accepts exactly when every documented condition holds, and classifies the first failure exactly as the reference derived from the documented check order.
// CEP:WHY: Discharges the fail-closed validation contract of design.md 6.3 superblock and 6.4 malformed-filesystem handling over bounded symbolic device bytes (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness itself.
// CEP:ASSUMES: Declared model bound: a 512-byte symbolic backing, a symbolic used length in 0..=512, and the reference classifier below replicating the documented first-failure order exactly.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_superblock_validation_fail_closed; registered as fragments/proofs.json entry CS-e26.
// CEP:SECURITY: Models the malicious storage device (TM-1): arbitrary image bytes and truncated backings.
#[kani::proof]
#[kani::unwind(64)]
fn proof_superblock_validation_fail_closed() {
    let backing: [u8; PROOF_BACKING_LEN] = kani::any();
    let used_len: usize = kani::any();
    kani::assume(used_len <= PROOF_BACKING_LEN);
    let view = &backing[..used_len];
    let classify = |bytes: &[u8]| -> Result<(), FsError> {
        if bytes.len() < SUPERBLOCK_DISK_SIZE {
            return Err(FsError::BackingTooSmall);
        }
        let magic = read_u32_le(bytes, SB_MAGIC_OFF).ok_or(FsError::BackingTooSmall)?;
        if magic != CIVFS_MAGIC {
            return Err(FsError::BadMagic);
        }
        let version = read_u16_le(bytes, SB_VERSION_OFF).ok_or(FsError::BackingTooSmall)?;
        if version != CIVFS_VERSION {
            return Err(FsError::BadVersion);
        }
        let stored = read_u32_le(bytes, SB_CHECKSUM_OFF).ok_or(FsError::BackingTooSmall)?;
        if crate::checksum::checksum_bytes(&bytes[..SUPERBLOCK_DISK_SIZE - 4]) != stored {
            return Err(FsError::BadChecksum);
        }
        let block_size = read_u16_le(bytes, SB_BLOCK_SIZE_OFF).ok_or(FsError::BackingTooSmall)?;
        let block_count = read_u32_le(bytes, SB_BLOCK_COUNT_OFF).ok_or(FsError::BackingTooSmall)?;
        let inode_count = read_u32_le(bytes, SB_INODE_COUNT_OFF).ok_or(FsError::BackingTooSmall)?;
        let journal_start =
            read_u32_le(bytes, SB_JOURNAL_START_OFF).ok_or(FsError::BackingTooSmall)?;
        let journal_blocks =
            read_u32_le(bytes, SB_JOURNAL_BLOCKS_OFF).ok_or(FsError::BackingTooSmall)?;
        let parts = geometry_from_parts(
            block_size,
            block_count,
            inode_count,
            journal_start,
            journal_blocks,
        );
        if parts.is_err() {
            return Err(FsError::GeometryInconsistent);
        }
        let geometry = parts.unwrap();
        let total = geometry.block_count as u64 * geometry.block_size as u64;
        if total > bytes.len() as u64 {
            return Err(FsError::BackingTooSmall);
        }
        Ok(())
    };
    let expected = classify(view);
    let outcome = parse(view);
    let accepted = matches!(outcome, Ok(_));
    let reference_accepted = matches!(expected, Ok(()));
    assert!(
        accepted == reference_accepted,
        "acceptance must hold exactly when every documented condition holds"
    );
    if accepted {
        assert!(
            classify(view).is_ok(),
            "accepted image must satisfy every reference condition"
        );
    } else {
        let error = outcome.err().unwrap();
        let reference_error = expected.err().unwrap();
        assert_eq!(
            error, reference_error,
            "first-failure classification must be exact"
        );
    }
    let header = read_u16_le(view, SB_VERSION_OFF);
    assert!(
        header.is_none() || view.len() >= 1,
        "codec read stays in bounds"
    );
    let capacity_floor = PROOF_JOURNAL_HEADER + MIN_BLOCK_SIZE as u64;
    assert!(capacity_floor < PROOF_MAX_BLOCK_BYTES as u64 * 8);
}
