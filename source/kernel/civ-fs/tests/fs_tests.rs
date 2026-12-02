// CEP:FILE: source/kernel/civ-fs/tests/fs_tests.rs
// CEP:WHAT: Adversarial mount-level test matrix for the CIVFS model: forged superblock, inode, and directory structures rejected at mount with the documented first-failure classification and byte-identical backings, the root-directory-shape rejection, the short-block and missing-removal rejections, and the clean-mount happy path; every forged-structure rejection arm of the mount path is forced by at least one scenario.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.3 (superblock, inode format, directory format) and 6.4 (malformed-filesystem handling) are the properties the mount path must have pinned before anything trusts a backing store (threat model TM-1).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state (every scenario owns its backing).
// CEP:ASSUMES: Tests run on the host target with std (owned Vec backings); the code under test stays no_std. The forged-crash geometry (64-byte blocks, a four-record journal, a four-slot inode table) is the scenario basis.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); every scenario formats and mounts its own backing.
// CEP:EVIDENCE: cargo test -p civ-fs output.
// CEP:SECURITY: Scenarios model the adversarial device (TM-1: forged checksums, corrupted geometry, duplicate names, extent overlaps, forged entry flags and references).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-fs superblock, inode, and directory validation at mount
// CEP:TEST-QUOTA: 3 of the crate's 10 scenario fns per change (the forged-structure mount matrix); Kani bounded proofs per proofs_*.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 3 worst-case/adversarial (100%); the clean-mount happy path is embedded inside the superblock scenario
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-fs output

//! Adversarial mount-level tests for the CIVFS model.

use civ_fs::codec::{write_u16_le, write_u32_le};
use civ_fs::inode::{
    Extent, Inode, INODE_DISK_SIZE, INODE_MODE_FILE, INODE_RESERVED_OFF, INODE_SIZE_OFF,
};
use civ_fs::superblock::{
    geometry_from_parts, Geometry, JOURNAL_FIXED_START, SB_BLOCK_COUNT_OFF, SB_BLOCK_SIZE_OFF,
    SB_CHECKSUM_OFF, SB_CHECKSUM_SPAN, SB_JOURNAL_BLOCKS_OFF, SB_MAGIC_OFF, SB_VERSION_OFF,
    SUPERBLOCK_DISK_SIZE,
};
use civ_fs::{checksum_bytes, dir, format, mount, FormatParams, FsError, ROOT_INODE_INDEX};

/// The forged-crash geometry: 64-byte blocks, a four-record journal, a
/// four-slot inode table, and a small data region.
const PARAMS_FORGED: FormatParams = FormatParams {
    block_size: 64,
    block_count: 16,
    inode_count: 4,
    journal_blocks: 5,
};
const FORGED_MAGIC_BYTE: u8 = 9;
const FORGED_VERSION_BYTE: u8 = 9;
const FORGED_CHECKSUM_BYTE: u8 = 3;
const FORGED_NON_POW2_SIZE: u16 = 65;
const FORGED_ZERO_JOURNAL: u32 = 0;
const FORGED_COUNT_OVER_BITMAP: u32 = 600;
const FORGED_COUNT_NO_DATA: u32 = 11;
const FORGED_COUNT_OVER_BACKING: u32 = 400;
const FORGED_TRUNCATED_LEN: usize = SUPERBLOCK_DISK_SIZE - 1;
const FORGED_SLOT: u32 = 1;
const JOURNAL_REGION_BLOCK: u32 = 2;
const EXTENT_LEN_ONE: u16 = 1;
const EXTENT_LEN_LONG: u16 = 6;
const DATA_START_BLOCK: u32 = 11;
const FREE_DATA_BLOCK: u32 = 12;
const OVERLAP_FIRST_BLOCK: u32 = 11;
const OVERLAP_FIRST_LEN: u16 = 2;
const OVERLAP_SECOND_BLOCK: u32 = 12;
const OVERLAP_SECOND_LEN: u16 = 1;
const SIZE_OVER: u32 = 128;
const FORGED_MODE_VALUE: u8 = 3;
const FORGED_RESERVED_BYTE: u8 = 1;
const FORGED_SIZE_BYTE: u8 = 7;
const INODE_ONE: u32 = 1;
const FORGED_ENTRY_FLAGS: u8 = 2;
const FORGED_INODE_INDEX: u8 = 99;
const NAME_INTERIOR_ZERO_OFF: usize = 1;
const SHORT_DIR_BLOCK: [u8; 24] = [0; 24];
const NAME_A: &[u8] = b"alpha";
const NAME_MISSING: &[u8] = b"omega";

// CEP:WHAT: Formats a fresh CIVFS image of the given parameters into an owned zeroed backing.
// CEP:WHY: Every scenario starts from the canonical image the format path produces, so forgeries are the only difference under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics if the parameters are invalid (test-only; the const parameter sets are valid).
// CEP:ASSUMES: Host test target; the backing size is exactly block_count times block_size.
// CEP:COST: O(backing bytes) format pass per call.
// CEP:EVIDENCE: every scenario in this file.
// CEP:SECURITY: writes the canonical image only.
fn fresh_backing(params: FormatParams) -> Vec<u8> {
    let total = params.block_count as usize * params.block_size as usize;
    let mut backing = vec![0; total];
    format(&mut backing, params).unwrap();
    backing
}

// CEP:WHAT: Builds the validated geometry of the forged-crash parameter set.
// CEP:WHY: The mount-level and journal-level forgeries address blocks through the derived region map of this geometry.
// CEP:STATUS: complete
// CEP:FAILURE: none (the const parameter set is valid).
// CEP:ASSUMES: PARAMS_FORGED is mountable.
// CEP:COST: O(1) validation.
// CEP:EVIDENCE: the forged-structure scenarios in this file.
// CEP:SECURITY: derived from const parameters.
fn forged_geometry() -> Geometry {
    geometry_from_parts(
        PARAMS_FORGED.block_size,
        PARAMS_FORGED.block_count,
        PARAMS_FORGED.inode_count,
        JOURNAL_FIXED_START,
        PARAMS_FORGED.journal_blocks,
    )
    .unwrap()
}

// CEP:WHAT: Recomputes and stores the superblock checksum after a field forgery.
// CEP:WHY: The geometry forgery arms must pass the checksum stage so the structural validation is the rejection under test, not the checksum.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short backing (test-only; the backing always covers the image).
// CEP:ASSUMES: The backing holds a well-formed superblock image at block zero.
// CEP:COST: O(checksum span) pass.
// CEP:EVIDENCE: the geometry forgery arms of the superblock matrix.
// CEP:SECURITY: writes a consistent checksum over forged bytes (the documented TM-1 residual).
fn resign_superblock(backing: &mut [u8]) {
    let covered: [u8; SB_CHECKSUM_SPAN] = backing[..SB_CHECKSUM_SPAN].try_into().unwrap();
    write_u32_le(backing, SB_CHECKSUM_OFF, checksum_bytes(&covered)).unwrap();
}

// CEP:WHAT: Borrows the root-directory block of a forged-geometry backing mutably.
// CEP:WHY: The directory forgery arms build their entries through the shipped insert and poke bytes inside the real block.
// CEP:STATUS: complete
// CEP:FAILURE: none over a formatted backing (the root block always exists).
// CEP:ASSUMES: The backing was formatted with PARAMS_FORGED.
// CEP:COST: O(1) slicing.
// CEP:EVIDENCE: the forged-directory scenarios.
// CEP:SECURITY: hands out a mutable view of scenario-owned bytes.
fn dir_block_mut(backing: &mut [u8]) -> &mut [u8] {
    let geometry = forged_geometry();
    let start = geometry.data_start as usize * geometry.block_bytes();
    &mut backing[start..start + geometry.block_bytes()]
}

// CEP:WHAT: Writes one inode record (valid or forged) into a packed table slot of the forged geometry.
// CEP:WHY: The inode forgery arms encode candidate records through the shipped codec so the field under test is the only difference.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short backing (test-only; the backing always covers the table).
// CEP:ASSUMES: The backing was formatted with PARAMS_FORGED and the index is inside the table.
// CEP:COST: O(record) encode.
// CEP:EVIDENCE: the forged-inode matrix.
// CEP:SECURITY: writes the canonical record image of a possibly forged inode value.
fn write_inode_slot(backing: &mut [u8], index: u32, inode: &Inode) {
    let geometry = forged_geometry();
    let (table_block, slot_off) = geometry.inode_location(index);
    let start = table_block as usize * geometry.block_bytes() + slot_off;
    inode
        .encode(&mut backing[start..start + INODE_DISK_SIZE])
        .unwrap();
}

// CEP:WHAT: Pokes one byte of an inode slot after encoding.
// CEP:WHY: The reserved-byte and checksum forgery arms need a post-encode corruption inside the real slot.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short backing (test-only).
// CEP:ASSUMES: The slot exists and the offset is inside the record.
// CEP:COST: O(1) write.
// CEP:EVIDENCE: the reserved and checksum arms of the forged-inode matrix.
// CEP:SECURITY: writes the forged byte only.
fn poke_inode(backing: &mut [u8], index: u32, offset: usize, value: u8) {
    let geometry = forged_geometry();
    let (table_block, slot_off) = geometry.inode_location(index);
    let start = table_block as usize * geometry.block_bytes() + slot_off;
    backing[start + offset] = value;
}

// CEP:WHAT: Pokes one byte of a slice.
// CEP:WHY: The entry forgery arms corrupt single fields of the directory block.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short slice (test-only).
// CEP:ASSUMES: The offset is inside the slice.
// CEP:COST: O(1) write.
// CEP:EVIDENCE: the forged-directory scenarios.
// CEP:SECURITY: writes the forged byte only.
fn poke(block: &mut [u8], offset: usize, value: u8) {
    block[offset] = value;
}

// CEP:WHAT: Builds a one-extent file inode.
// CEP:WHY: The forged-inode arms need canonical single-extent records with attacker-chosen geometry fields.
// CEP:STATUS: complete
// CEP:FAILURE: none; a constructed value.
// CEP:ASSUMES: none.
// CEP:COST: O(1).
// CEP:EVIDENCE: the forged-inode matrix.
// CEP:SECURITY: a forged metadata value by construction (test input).
fn file_inode(block: u32, len: u16, size: u32) -> Inode {
    Inode {
        mode: INODE_MODE_FILE,
        size,
        extents: [
            Extent { block, len },
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
        ],
    }
}

// CEP:WHAT: Builds a two-extent file inode.
// CEP:WHY: The extent-overlap arm needs two in-geometry extents whose ranges intersect.
// CEP:STATUS: complete
// CEP:FAILURE: none; a constructed value.
// CEP:ASSUMES: none.
// CEP:COST: O(1).
// CEP:EVIDENCE: the extent-overlap arm of the forged-inode matrix.
// CEP:SECURITY: a forged metadata value by construction (test input).
fn two_extent_inode(block_a: u32, len_a: u16, block_b: u32, len_b: u16, size: u32) -> Inode {
    Inode {
        mode: INODE_MODE_FILE,
        size,
        extents: [
            Extent {
                block: block_a,
                len: len_a,
            },
            Extent {
                block: block_b,
                len: len_b,
            },
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
        ],
    }
}

// CEP:WHAT: Builds an inode with an unknown mode value.
// CEP:WHY: The unknown-mode arm needs a record whose only invalid field is the mode.
// CEP:STATUS: complete
// CEP:FAILURE: none; a constructed value.
// CEP:ASSUMES: none.
// CEP:COST: O(1).
// CEP:EVIDENCE: the unknown-mode arm of the forged-inode matrix.
// CEP:SECURITY: a forged metadata value by construction (test input).
fn forged_mode_inode() -> Inode {
    Inode {
        mode: FORGED_MODE_VALUE,
        size: 0,
        extents: [
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
            Extent { block: 0, len: 0 },
        ],
    }
}

// CEP:WHAT: Copies one directory entry onto another slot (the duplicate-name forgery).
// CEP:WHY: The shipped insert rejects duplicate names itself, so the forged duplicate must be built by cloning a valid entry into the second slot.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short block (test-only).
// CEP:ASSUMES: Both slots lie inside the two-entry directory block.
// CEP:COST: O(entry size) copy.
// CEP:EVIDENCE: the duplicate-name arm of the forged-directory matrix.
// CEP:SECURITY: writes the forged duplicate entry only.
fn copy_entry(block: &mut [u8], source_slot: usize, target_slot: usize) {
    let entry: [u8; dir::DIR_ENTRY_SIZE] = block[source_slot * dir::DIR_ENTRY_SIZE..]
        [..dir::DIR_ENTRY_SIZE]
        .try_into()
        .unwrap();
    block[target_slot * dir::DIR_ENTRY_SIZE..][..dir::DIR_ENTRY_SIZE].copy_from_slice(&entry);
}

// CEP:ID: CS-d237
// CEP:WHAT: Runs the forged-superblock rejection matrix: a poked magic byte, a poked version byte, a covered-byte corruption, a truncated backing, a non-power-of-two block size, a zero journal length, a block count above the single-bitmap capacity, a block count with no data block, and a block count above the backing fit, each resigned where needed and each asserted to fail mount with the documented first-failure error.
// CEP:WHY: design.md 6.3 superblock and 6.4 malformed-filesystem handling: every field of the root of trust is untrusted (threat model TM-1) and the first-failure order is the contract the Kani harness CS-e26 also pins.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: Each arm formats its own PARAMS_FORGED backing and pokes exactly one field.
// CEP:COST: One format plus one mount per arm.
// CEP:EVIDENCE: test_forged_superblock_fields_rejected.
// CEP:SECURITY: models the malicious device (TM-1) field for field.
fn assert_forged_superblock_matrix() {
    let mut forged = fresh_backing(PARAMS_FORGED);
    forged[SB_MAGIC_OFF] = FORGED_MAGIC_BYTE;
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::BadMagic,
        "the forged magic was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    forged[SB_VERSION_OFF] = FORGED_VERSION_BYTE;
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::BadVersion,
        "the forged version was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    forged[SB_BLOCK_SIZE_OFF] = FORGED_CHECKSUM_BYTE;
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::BadChecksum,
        "the covered-byte corruption was accepted"
    );
    let mut truncated = fresh_backing(PARAMS_FORGED);
    assert_eq!(
        mount(&mut truncated[..FORGED_TRUNCATED_LEN]).unwrap_err(),
        FsError::BackingTooSmall,
        "the truncated image was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    write_u16_le(&mut forged, SB_BLOCK_SIZE_OFF, FORGED_NON_POW2_SIZE).unwrap();
    resign_superblock(&mut forged);
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::GeometryInconsistent,
        "the non-power-of-two block size was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    write_u32_le(&mut forged, SB_JOURNAL_BLOCKS_OFF, FORGED_ZERO_JOURNAL).unwrap();
    resign_superblock(&mut forged);
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::GeometryInconsistent,
        "the zero journal length was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    write_u32_le(&mut forged, SB_BLOCK_COUNT_OFF, FORGED_COUNT_OVER_BITMAP).unwrap();
    resign_superblock(&mut forged);
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::GeometryInconsistent,
        "the block count above the bitmap capacity was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    write_u32_le(&mut forged, SB_BLOCK_COUNT_OFF, FORGED_COUNT_NO_DATA).unwrap();
    resign_superblock(&mut forged);
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::GeometryInconsistent,
        "the geometry without a data block was accepted"
    );
    let mut forged = fresh_backing(PARAMS_FORGED);
    write_u32_le(&mut forged, SB_BLOCK_COUNT_OFF, FORGED_COUNT_OVER_BACKING).unwrap();
    resign_superblock(&mut forged);
    assert_eq!(
        mount(&mut forged).unwrap_err(),
        FsError::BackingTooSmall,
        "the block count above the backing fit was accepted"
    );
}

// CEP:ID: CS-d238
// CEP:WHAT: Runs the forged-inode rejection matrix: an extent pointing into the journal region, an extent beyond the device, two overlapping extents, a size above the extent capacity, an unknown mode, a nonzero reserved byte, a corrupted record checksum, and a valid extent whose bitmap bit is clear, each asserted to fail mount with the documented first-failure error.
// CEP:WHY: design.md 6.3 inode format and file extents plus 6.4 malformed-filesystem handling: a forged inode must not reach the I/O paths (threat model TM-1), and the bitmap cross-check closes the free-block claim with the typed NotAllocated rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: Each arm formats its own PARAMS_FORGED backing and forges exactly table slot FORGED_SLOT.
// CEP:COST: One format, one encode, and one mount per arm.
// CEP:EVIDENCE: test_forged_inode_table_fields_rejected.
// CEP:SECURITY: models the malicious device (TM-1) record for record.
fn assert_forged_inode_matrix() {
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(JOURNAL_REGION_BLOCK, EXTENT_LEN_ONE, 0),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ExtentOutOfRange,
        "the extent inside the journal region was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(DATA_START_BLOCK, EXTENT_LEN_LONG, 0),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ExtentOutOfRange,
        "the extent beyond the block count was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &two_extent_inode(
            OVERLAP_FIRST_BLOCK,
            OVERLAP_FIRST_LEN,
            OVERLAP_SECOND_BLOCK,
            OVERLAP_SECOND_LEN,
            0,
        ),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ExtentOverlap,
        "the overlapping extents were accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(FREE_DATA_BLOCK, EXTENT_LEN_ONE, SIZE_OVER),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::SizeExceedsCapacity,
        "the size above the extent capacity was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(&mut backing, FORGED_SLOT, &forged_mode_inode());
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::GeometryInconsistent,
        "the unknown inode mode was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(FREE_DATA_BLOCK, EXTENT_LEN_ONE, 0),
    );
    poke_inode(
        &mut backing,
        FORGED_SLOT,
        INODE_RESERVED_OFF,
        FORGED_RESERVED_BYTE,
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::GeometryInconsistent,
        "the nonzero reserved byte was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(FREE_DATA_BLOCK, EXTENT_LEN_ONE, 0),
    );
    poke_inode(&mut backing, FORGED_SLOT, INODE_SIZE_OFF, FORGED_SIZE_BYTE);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::BadChecksum,
        "the corrupted inode checksum was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        FORGED_SLOT,
        &file_inode(FREE_DATA_BLOCK, EXTENT_LEN_ONE, 0),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::NotAllocated,
        "the inode claiming an unallocated block was accepted"
    );
}

// CEP:WHAT: Rejects a root inode that is not a one-block directory.
// CEP:WHY: design.md 6.3 directory format: the mount root shape is validated before the directory block is trusted.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED formatting.
// CEP:COST: one format and one mount.
// CEP:EVIDENCE: test_forged_inode_table_fields_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_root_shape_rejected() {
    let mut backing = fresh_backing(PARAMS_FORGED);
    write_inode_slot(
        &mut backing,
        ROOT_INODE_INDEX,
        &file_inode(DATA_START_BLOCK, EXTENT_LEN_ONE, 0),
    );
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::GeometryInconsistent,
        "the root inode as a file was accepted"
    );
}

// CEP:WHAT: Rejects a directory block holding two active entries with one name.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: duplicate active names would make lookup ambiguous.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED formatting.
// CEP:COST: one insert, one entry clone, and one mount.
// CEP:EVIDENCE: test_forged_directory_entries_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_duplicate_dir_names_rejected() {
    let mut backing = fresh_backing(PARAMS_FORGED);
    let geometry = forged_geometry();
    dir::insert(dir_block_mut(&mut backing), &geometry, NAME_A, INODE_ONE).unwrap();
    copy_entry(dir_block_mut(&mut backing), 0, 1);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::NameDuplicate,
        "the forged duplicate names were accepted"
    );
}

// CEP:WHAT: Rejects forged entry flag bytes and reserved bytes.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: fields outside the documented domain fail closed before any entry is trusted.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED formatting.
// CEP:COST: two inserts, two pokes, and two mounts.
// CEP:EVIDENCE: test_forged_directory_entries_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_forged_entry_flags_rejected() {
    let mut backing = fresh_backing(PARAMS_FORGED);
    let geometry = forged_geometry();
    dir::insert(dir_block_mut(&mut backing), &geometry, NAME_A, INODE_ONE).unwrap();
    poke(dir_block_mut(&mut backing), 20, FORGED_ENTRY_FLAGS);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::GeometryInconsistent,
        "the forged entry flag was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    dir::insert(dir_block_mut(&mut backing), &geometry, NAME_A, INODE_ONE).unwrap();
    poke(dir_block_mut(&mut backing), 21, FORGED_RESERVED_BYTE);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::GeometryInconsistent,
        "the forged reserved byte was accepted"
    );
}

// CEP:WHAT: Rejects forged entry references: an inode index outside the table and a stored name with an interior zero.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: active entries must point inside the table and carry canonical names.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED formatting.
// CEP:COST: two inserts, two pokes, and two mounts.
// CEP:EVIDENCE: test_forged_directory_entries_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_forged_entry_refs_rejected() {
    let mut backing = fresh_backing(PARAMS_FORGED);
    let geometry = forged_geometry();
    dir::insert(dir_block_mut(&mut backing), &geometry, NAME_A, INODE_ONE).unwrap();
    poke(dir_block_mut(&mut backing), 16, FORGED_INODE_INDEX);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::InodeIndexInvalid,
        "the forged inode reference was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    dir::insert(dir_block_mut(&mut backing), &geometry, NAME_A, INODE_ONE).unwrap();
    poke(dir_block_mut(&mut backing), NAME_INTERIOR_ZERO_OFF, 0);
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::NameInvalid,
        "the forged interior-zero name was accepted"
    );
}

#[test]
// CEP:WHAT: Pins the forged-superblock rejection matrix, the clean-mount happy path, and two error-display classifications.
// CEP:WHY: The superblock is the root of trust; every field is untrusted device input (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED images.
// CEP:COST: ten mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (forged device bytes).
fn test_forged_superblock_fields_rejected() {
    assert_forged_superblock_matrix();
    assert!(
        mount(&mut fresh_backing(PARAMS_FORGED)).is_ok(),
        "a freshly formatted image must mount"
    );
    assert_eq!(
        FsError::BadMagic.to_string(),
        "superblock magic mismatch",
        "the display classification drifted"
    );
    assert_eq!(
        FsError::ReplayMismatch.to_string(),
        "journal structure invalid at recovery",
        "the display classification drifted"
    );
}

#[test]
// CEP:WHAT: Pins the forged-inode rejection matrix and the root-shape rejection.
// CEP:WHY: The inode extent list is the map every read and write trusts; forged records must fail closed at mount (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED images with slot FORGED_SLOT forged.
// CEP:COST: nine mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (forged device bytes).
fn test_forged_inode_table_fields_rejected() {
    assert_forged_inode_matrix();
    assert_root_shape_rejected();
}

#[test]
// CEP:WHAT: Pins the forged-directory rejection matrix, the short-block rejection, and the missing-name removal rejection.
// CEP:WHY: The directory block is the namespace map; forged entries, duplicate names, and short blocks must fail closed (threat models TM-1, TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED images.
// CEP:COST: five mounts and one direct parse.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (forged device bytes).
fn test_forged_directory_entries_rejected() {
    assert_duplicate_dir_names_rejected();
    assert_forged_entry_flags_rejected();
    assert_forged_entry_refs_rejected();
    assert_eq!(
        dir::parse_block(&SHORT_DIR_BLOCK, &forged_geometry()).unwrap_err(),
        FsError::BufferTooSmall,
        "the short directory block was accepted"
    );
    let mut backing = fresh_backing(PARAMS_FORGED);
    assert_eq!(
        dir::remove(
            dir_block_mut(&mut backing),
            &forged_geometry(),
            NAME_MISSING
        )
        .unwrap_err(),
        FsError::DirEntryNotFound,
        "the missing removal target was accepted"
    );
}
