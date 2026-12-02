// CEP:FILE: source/kernel/civ-fs/src/superblock.rs
// CEP:WHAT: The CIVFS superblock: magic, version, geometry (block size, block count, inode count, journal start and length), a checksum over the superblock bytes, the derived region map (bitmap block, inode-table span, data start), the fail-closed validation with a documented first-failure order, and the codec that writes a fresh superblock.
// CEP:WHY: design.md 6.3 requires a superblock with checksums and consistent geometry as the root of trust for every later structure; design.md 6.4 malformed-filesystem handling and threat model TM-1 make every superblock field untrusted, so validation is total, ordered, and exact before any derived region is used.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse returns BackingTooSmall, BadMagic, BadVersion, BadChecksum, GeometryInconsistent, in that documented first-failure order; from_parts returns GeometryInconsistent for structural inconsistency; encode returns BufferTooSmall for a short output slice; no panic path exists.
// CEP:ASSUMES: Block size is a power of two between MIN_BLOCK_SIZE and MAX_BLOCK_SIZE (64 to 512 bytes, the model bound; real device geometry adaptation is ticket CEP-138); the bitmap occupies exactly one block, so block_count is at most eight times the block size (multi-block bitmaps are ticket CEP-139); the journal starts at the fixed block JOURNAL_FIXED_START so every journal write target lies after the journal region; the inode table immediately follows the bitmap; the backing is at least block_count times block_size bytes.
// CEP:COST: parse and from_parts are O(1) field reads plus a 24-byte checksum pass; encode is O(1) plus the same checksum pass.
// CEP:EVIDENCE: forged-superblock matrix in tests/fs_tests.rs; Kani harness proof_superblock_validation_fail_closed pins the exact iff-acceptance and first-failure classification over bounded symbolic bytes.
// CEP:SECURITY: Every field is untrusted (threat model TM-1 malicious storage device); validation precedes any use, and the checksum is a corruption detector whose forgery limit is documented in checksum.rs (ticket CEP-140).

//! Superblock and on-disk geometry of CIVFS.

use crate::checksum::checksum_bytes;
use crate::codec::{read_u16_le, read_u32_le, write_u16_le, write_u32_le};
use crate::error::FsError;
use crate::inode::INODE_DISK_SIZE;
use crate::journal::JOURNAL_HEADER_SIZE;

/// On-disk magic: the ASCII bytes `CIVF` read as a little-endian u32.
pub const CIVFS_MAGIC: u32 = u32::from_le_bytes(*b"CIVF");
/// Supported on-disk format version.
pub const CIVFS_VERSION: u16 = 1;
/// Smallest supported block size in bytes (model bound).
pub const MIN_BLOCK_SIZE: u16 = 64;
/// Largest supported block size in bytes (model bound; ticket CEP-138 for
/// real device geometry).
pub const MAX_BLOCK_SIZE: u16 = 512;
/// The journal starts immediately after the superblock; every replay write
/// target therefore lies after the journal region.
pub const JOURNAL_FIXED_START: u32 = 1;
/// The allocation bitmap occupies exactly one block (model bound; ticket
/// CEP-139 for multi-block bitmaps).
pub const BITMAP_BLOCK_COUNT: u32 = 1;
/// Bits tracked per bitmap byte.
pub const BITS_PER_BYTE: u32 = 8;
/// Total bytes of the on-disk superblock image (fields plus checksum).
pub const SUPERBLOCK_DISK_SIZE: usize = 24 + 4;
/// Byte offset of the magic field.
pub const SB_MAGIC_OFF: usize = 0;
/// Byte offset of the version field.
pub const SB_VERSION_OFF: usize = 4;
/// Byte offset of the block-size field.
pub const SB_BLOCK_SIZE_OFF: usize = 6;
/// Byte offset of the block-count field.
pub const SB_BLOCK_COUNT_OFF: usize = 8;
/// Byte offset of the inode-count field.
pub const SB_INODE_COUNT_OFF: usize = 12;
/// Byte offset of the journal-start field.
pub const SB_JOURNAL_START_OFF: usize = 16;
/// Byte offset of the journal-length field.
pub const SB_JOURNAL_BLOCKS_OFF: usize = 20;
/// Byte offset of the checksum field (checksum covers bytes before it).
pub const SB_CHECKSUM_OFF: usize = 24;
/// Superblock bytes covered by the checksum field.
pub const SB_CHECKSUM_SPAN: usize = 24;
/// Smallest journal record count a mountable geometry must hold (one
/// BEGIN, one WRITE, one COMMIT).
pub const MIN_JOURNAL_RECORDS: u64 = 3;

/// The validated on-disk geometry and its derived region map.
///
/// Region layout, in block indices: block zero holds the superblock;
/// blocks `journal_start .. journal_start + journal_blocks` hold the
/// write-ahead journal; the next block holds the allocation bitmap;
/// then the fixed inode table; every block from `data_start` upward is
/// the data region. All derived fields are computed by
/// `geometry_from_parts` under checked arithmetic.
///
/// The struct is only constructible through validation: `from_parts`
/// (structural checks) or [`parse`] (adds magic, version, checksum, and
/// backing-fit checks), so no `Geometry` value exists for a malformed
/// superblock (fail closed, threat model TM-1).
///
/// Cost: [`parse`] and [`geometry_from_parts`] are O(1) field reads plus one
/// 24-byte checksum pass; every accessor is O(1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Filesystem block size in bytes.
    pub block_size: u16,
    /// Total block count of the filesystem.
    pub block_count: u32,
    /// Number of inode table slots.
    pub inode_count: u32,
    /// First journal block.
    pub journal_start: u32,
    /// Journal length in blocks.
    pub journal_blocks: u32,
    /// Block index of the single allocation-bitmap block.
    pub bitmap_block: u32,
    /// First inode-table block.
    pub inode_table_start: u32,
    /// Inode-table length in blocks.
    pub inode_table_blocks: u32,
    /// First data block: every block here and above is allocatable file
    /// space.
    pub data_start: u32,
}

/// Validates the raw superblock fields and derives the region map.
///
/// Rejects every inconsistent geometry (non-power-of-two or out-of-range
/// block size, zero counts, a journal start other than the fixed block, a
/// block count above the single-bitmap capacity, a region overflow, no
/// data block, or a journal too small for one transaction) with
/// [`GeometryInconsistent`](FsError::GeometryInconsistent) under checked
/// arithmetic; success returns the derived region map.
///
/// Cost: O(1) comparisons and checked adds.
// CEP:ID: CS-d203
// CEP:WHAT: Validates the raw superblock fields and derives the region map, rejecting every inconsistent geometry with GeometryInconsistent under checked arithmetic.
// CEP:WHY: design.md 6.3 superblock and geometry consistency: block sizes, region spans, and the single-block bitmap bound must all be consistent before any derived offset is trusted (design.md 6.4 malformed-filesystem handling; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns GeometryInconsistent for a non-power-of-two or out-of-range block size, a zero block, inode, or journal count, a journal start other than the fixed block, a block count above the single-bitmap capacity, an inode table or journal that overflows the block count, a geometry with no data block, or a journal too small for one transaction; returns no other error and never panics.
// CEP:ASSUMES: The bounds documented in the module header (block size 64 to 512 as a power of two, one bitmap block, journal at the fixed start); the caller checks magic, version, checksum, and backing fit separately (see parse).
// CEP:COST: O(1): a constant number of comparisons and checked adds; no loop except the power-of-two bit test.
// CEP:EVIDENCE: forged-geometry matrix in tests/fs_tests.rs; reference-agreement assertions in the Kani harness proof_superblock_validation_fail_closed.
// CEP:SECURITY: Every argument is an untrusted decoded field (threat model TM-1); no derived offset is produced unless every check passes.
pub fn geometry_from_parts(
    block_size: u16,
    block_count: u32,
    inode_count: u32,
    journal_start: u32,
    journal_blocks: u32,
) -> Result<Geometry, FsError> {
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size)
        || (block_size & (block_size - 1)) != 0
    {
        return Err(FsError::GeometryInconsistent);
    }
    if block_count == 0 || inode_count == 0 || journal_blocks == 0 {
        return Err(FsError::GeometryInconsistent);
    }
    if journal_start != JOURNAL_FIXED_START {
        return Err(FsError::GeometryInconsistent);
    }
    let bitmap_bits = BITS_PER_BYTE * block_size as u32;
    if block_count > bitmap_bits {
        return Err(FsError::GeometryInconsistent);
    }
    let bitmap_block = journal_start
        .checked_add(journal_blocks)
        .ok_or(FsError::GeometryInconsistent)?;
    let inode_table_start = bitmap_block
        .checked_add(BITMAP_BLOCK_COUNT)
        .ok_or(FsError::GeometryInconsistent)?;
    let block_bytes = block_size as u64;
    let inodes_per_block = block_bytes / INODE_DISK_SIZE as u64;
    let inode_table_blocks = (inode_count as u64).div_ceil(inodes_per_block);
    if inode_table_blocks > u32::MAX as u64 {
        return Err(FsError::GeometryInconsistent);
    }
    let inode_table_blocks_u32 = inode_table_blocks as u32;
    let data_start = inode_table_start
        .checked_add(inode_table_blocks_u32)
        .ok_or(FsError::GeometryInconsistent)?;
    if data_start >= block_count {
        return Err(FsError::GeometryInconsistent);
    }
    let journal_bytes = journal_blocks as u64 * block_bytes;
    let journal_record_size = JOURNAL_HEADER_SIZE as u64 + block_bytes;
    if journal_bytes / journal_record_size < MIN_JOURNAL_RECORDS {
        return Err(FsError::GeometryInconsistent);
    }
    Ok(Geometry {
        block_size,
        block_count,
        inode_count,
        journal_start,
        journal_blocks,
        bitmap_block,
        inode_table_start,
        inode_table_blocks: inode_table_blocks_u32,
        data_start,
    })
}

/// Validates and decodes the superblock of a caller-provided backing store.
///
/// First-failure order (documented, deterministic, and pinned by the Kani
/// harness `proof_superblock_validation_fail_closed`): a backing shorter
/// than the superblock image fails with
/// [`BackingTooSmall`](FsError::BackingTooSmall); then magic
/// ([`BadMagic`](FsError::BadMagic)), version
/// ([`BadVersion`](FsError::BadVersion)), checksum over the 24 covered
/// bytes ([`BadChecksum`](FsError::BadChecksum)), structural geometry
/// ([`GeometryInconsistent`](FsError::GeometryInconsistent)), and finally
/// the full backing fit (block count times block size above the backing
/// length, [`BackingTooSmall`](FsError::BackingTooSmall)). Acceptance
/// holds exactly when every condition holds.
///
/// Cost: O(1) field reads plus one 24-byte checksum pass.
// CEP:ID: CS-d204
// CEP:WHAT: Parses and validates the superblock from the head of an untrusted backing store with the documented first-failure order.
// CEP:WHY: design.md 6.3 superblock with checksum and design.md 6.4 malformed-filesystem handling make the mount path reject every forged field before any structure is trusted (threat model TM-1: the storage device is malicious).
// CEP:STATUS: complete
// CEP:FAILURE: BackingTooSmall for a backing shorter than the image or shorter than the geometry requires; BadMagic, BadVersion, BadChecksum, GeometryInconsistent per the documented order; never panics on any byte pattern.
// CEP:ASSUMES: The backing begins at the superblock image (block zero); field order and little-endian encoding per the named offsets.
// CEP:COST: O(1) field reads plus the 24-byte checksum pass; one bounds check per field.
// CEP:EVIDENCE: forged-superblock matrix in tests/fs_tests.rs; exact classification assertions in the Kani harness proof_superblock_validation_fail_closed.
// CEP:SECURITY: All bytes are untrusted device input (threat model TM-1); no field is used before its check passes.
pub fn parse(backing: &[u8]) -> Result<Geometry, FsError> {
    if backing.len() < SUPERBLOCK_DISK_SIZE {
        return Err(FsError::BackingTooSmall);
    }
    let magic = read_u32_le(backing, SB_MAGIC_OFF).ok_or(FsError::BackingTooSmall)?;
    if magic != CIVFS_MAGIC {
        return Err(FsError::BadMagic);
    }
    let version = read_u16_le(backing, SB_VERSION_OFF).ok_or(FsError::BackingTooSmall)?;
    if version != CIVFS_VERSION {
        return Err(FsError::BadVersion);
    }
    let stored_checksum = read_u32_le(backing, SB_CHECKSUM_OFF).ok_or(FsError::BackingTooSmall)?;
    let covered = backing
        .get(..SB_CHECKSUM_SPAN)
        .ok_or(FsError::BackingTooSmall)?;
    if checksum_bytes(covered) != stored_checksum {
        return Err(FsError::BadChecksum);
    }
    let block_size = read_u16_le(backing, SB_BLOCK_SIZE_OFF).ok_or(FsError::BackingTooSmall)?;
    let block_count = read_u32_le(backing, SB_BLOCK_COUNT_OFF).ok_or(FsError::BackingTooSmall)?;
    let inode_count = read_u32_le(backing, SB_INODE_COUNT_OFF).ok_or(FsError::BackingTooSmall)?;
    let journal_start =
        read_u32_le(backing, SB_JOURNAL_START_OFF).ok_or(FsError::BackingTooSmall)?;
    let journal_blocks =
        read_u32_le(backing, SB_JOURNAL_BLOCKS_OFF).ok_or(FsError::BackingTooSmall)?;
    let geometry = geometry_from_parts(
        block_size,
        block_count,
        inode_count,
        journal_start,
        journal_blocks,
    )?;
    let total_bytes = geometry.block_count as u64 * geometry.block_size as u64;
    if total_bytes > backing.len() as u64 {
        return Err(FsError::BackingTooSmall);
    }
    Ok(geometry)
}

/// Encodes a validated geometry into a fresh superblock image.
///
/// Writes the seven little-endian fields at their named offsets and stores
/// the checksum of the 24 covered bytes in the checksum field.
// CEP:ID: CS-d205
// CEP:WHAT: Encodes the superblock image (fields plus checksum) of a validated geometry into a caller-provided slice.
// CEP:WHY: design.md 6.3 format path: a freshly formatted backing must carry a checksummed superblock that parse accepts round-trip.
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall when the output slice is shorter than the superblock image; never panics.
// CEP:ASSUMES: The geometry came from geometry_from_parts (already consistent); the output begins at the superblock image offset.
// CEP:COST: O(1) field writes plus the 24-byte checksum pass.
// CEP:EVIDENCE: format-then-mount round-trip in tests/fs_tests.rs.
// CEP:SECURITY: Writes only; the checksum protects the image against later corruption (ticket CEP-140 for the cryptographic limit).
pub fn encode(geometry: &Geometry, out: &mut [u8]) -> Result<(), FsError> {
    if out.len() < SUPERBLOCK_DISK_SIZE {
        return Err(FsError::BufferTooSmall);
    }
    write_u32_le(out, SB_MAGIC_OFF, CIVFS_MAGIC).ok_or(FsError::BufferTooSmall)?;
    write_u16_le(out, SB_VERSION_OFF, CIVFS_VERSION).ok_or(FsError::BufferTooSmall)?;
    write_u16_le(out, SB_BLOCK_SIZE_OFF, geometry.block_size).ok_or(FsError::BufferTooSmall)?;
    write_u32_le(out, SB_BLOCK_COUNT_OFF, geometry.block_count).ok_or(FsError::BufferTooSmall)?;
    write_u32_le(out, SB_INODE_COUNT_OFF, geometry.inode_count).ok_or(FsError::BufferTooSmall)?;
    write_u32_le(out, SB_JOURNAL_START_OFF, geometry.journal_start)
        .ok_or(FsError::BufferTooSmall)?;
    write_u32_le(out, SB_JOURNAL_BLOCKS_OFF, geometry.journal_blocks)
        .ok_or(FsError::BufferTooSmall)?;
    let covered = out.get(..SB_CHECKSUM_SPAN).ok_or(FsError::BufferTooSmall)?;
    let checksum = checksum_bytes(covered);
    write_u32_le(out, SB_CHECKSUM_OFF, checksum).ok_or(FsError::BufferTooSmall)?;
    Ok(())
}

impl Geometry {
    /// Block size in bytes as usize for slice arithmetic.
    // CEP:WHAT: Converts the block size to usize for byte-slice arithmetic.
    // CEP:WHY: The backing-store byte offsets are usize; one named conversion keeps the arithmetic units explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: block size is validated (64 to 512).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: used by every region-slicing path in fs.rs and journal.rs.
    // CEP:SECURITY: none; derived from a validated field.
    pub fn block_bytes(&self) -> usize {
        self.block_size as usize
    }

    /// First block after the journal region.
    // CEP:WHAT: Computes the first block after the journal (the bitmap block).
    // CEP:WHY: The region map and the journal write-target validation both need the journal end as one named accessor.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the validated geometry cannot overflow (checked at construction).
    // CEP:ASSUMES: journal_start plus journal_blocks is below the block count (validated).
    // CEP:COST: O(1) checked add.
    // CEP:EVIDENCE: journal.rs target validation and fs.rs region slicing.
    // CEP:SECURITY: derived from validated fields only.
    pub fn journal_end(&self) -> u32 {
        self.journal_start + self.journal_blocks
    }

    /// Locates an inode slot: (table block index, byte offset within block).
    ///
    /// Slots are packed `INODE_DISK_SIZE`-aligned per table block, so no
    /// slot straddles a block boundary.
    // CEP:WHAT: Maps an inode index to its table block and in-block byte offset using packed slots per block.
    // CEP:WHY: The fixed inode table (design.md 6.3 inode format) is addressed by slot index; packing keeps every 36-byte slot inside one block so the journal block-write path never straddles blocks.
    // CEP:STATUS: complete
    // CEP:FAILURE: none for validated indices; callers check the index against inode_count first (InodeIndexInvalid at the facade).
    // CEP:ASSUMES: index is below inode_count; the table span was validated by geometry_from_parts.
    // CEP:COST: O(1) divide and modulo.
    // CEP:EVIDENCE: inode parse/encode paths in fs.rs and tests.
    // CEP:SECURITY: callers validate the index before trusting the mapping (threat model TM-2).
    pub fn inode_location(&self, index: u32) -> (u32, usize) {
        let per_block = self.inodes_per_block() as u32;
        let table_block = index / per_block;
        let in_block = (index % per_block) as usize * INODE_DISK_SIZE;
        (self.inode_table_start + table_block, in_block)
    }

    /// Number of inode slots that fit in one inode-table block.
    // CEP:WHAT: Computes inode slots per table block.
    // CEP:WHY: Mount scans the table slot by slot; the bound is the validated block geometry.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; block size is a validated nonzero power of two.
    // CEP:ASSUMES: block size at least one inode slot (validated indirectly by the table fit).
    // CEP:COST: O(1) divide.
    // CEP:EVIDENCE: mount inode scan in fs.rs.
    // CEP:SECURITY: none; derived from validated fields.
    pub fn inodes_per_block(&self) -> usize {
        self.block_bytes() / INODE_DISK_SIZE
    }
}
