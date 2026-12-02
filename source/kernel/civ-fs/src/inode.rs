// CEP:FILE: source/kernel/civ-fs/src/inode.rs
// CEP:WHAT: The CIVFS inode format: mode (free, file, directory), byte size, a fixed small array of block extents (block index plus length in blocks), a per-inode checksum, strict validation (extents inside the data geometry, non-overlapping within one inode, size within the extent capacity, canonical reserved bytes), the codec, capacity arithmetic, and the append-growth policy for the write path.
// CEP:WHY: design.md 6.3 inode format and file extents require a validated, checksummed metadata record; design.md 6.4 malformed-filesystem handling and threat model TM-1 make every inode byte untrusted, so no extent is trusted before the whole record validates.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse returns BufferTooSmall for a short record, GeometryInconsistent for an unknown mode, nonzero reserved bytes, or a non-canonical zero-length extent, BadChecksum for a checksum mismatch, ExtentOutOfRange for an extent outside the data region or block count, ExtentOverlap for two extents of one inode covering the same block, and SizeExceedsCapacity for a size above the extent capacity; extend_for_append returns ExtentFull when no extent slot can represent the growth; never panics.
// CEP:ASSUMES: The fixed extent array holds at most EXTENTS_PER_INODE extents; extent lengths are u16 blocks; file data must live in the data region (blocks at or above the geometry data start), which also excludes every metadata block; directory size counts active entries and is bounded by the one-block directory capacity.
// CEP:COST: parse is O(extents) with a constant pairwise overlap check (six pairs); encode is O(record); extent_for_block is O(extents); extend_for_append is O(1).
// CEP:EVIDENCE: forged-inode matrix in tests/fs_tests.rs; Kani harness proof_inode_extents_validated pins the exact iff-acceptance of symbolic extent arrays.
// CEP:SECURITY: Inode bytes are untrusted device input (threat model TM-1); every field is validated before any extent is used for I/O.

//! Inode format and extent list of CIVFS.

use crate::checksum::checksum_bytes;
use crate::codec::{read_u16_le, read_u32_le, write_u16_le, write_u32_le};
use crate::error::FsError;
use crate::superblock::Geometry;

/// Byte offset of the extent length inside one extent record.
pub const EXTENT_BLOCK_OFF: usize = 4;

/// Total bytes of one on-disk inode record.
pub const INODE_DISK_SIZE: usize = 36;
/// Byte offset of the mode field.
pub const INODE_MODE_OFF: usize = 0;
/// Byte offset of the reserved byte (must be zero).
pub const INODE_RESERVED_OFF: usize = 1;
/// Byte offset of the size field.
pub const INODE_SIZE_OFF: usize = 2;
/// Byte offset of the extent array.
pub const INODE_EXTENTS_OFF: usize = 6;
/// Bytes of one on-disk extent (block u32 plus length u16).
pub const EXTENT_DISK_SIZE: usize = 6;
/// Extents held by one inode.
pub const EXTENTS_PER_INODE: usize = 4;
/// Byte offset of the inode checksum.
pub const INODE_CHECKSUM_OFF: usize = 30;
/// Inode bytes covered by the checksum field.
pub const INODE_CHECKSUM_SPAN: usize = 30;
/// First byte after the checksum field (start of the tail pad).
pub const INODE_PAD_START: usize = 34;
/// Mode value of a free table slot.
pub const INODE_MODE_FREE: u8 = 0;
/// Mode value of a regular file.
pub const INODE_MODE_FILE: u8 = 1;
/// Mode value of a directory.
pub const INODE_MODE_DIR: u8 = 2;
/// Highest mode value the parser accepts.
pub const INODE_MODE_MAX: u8 = 2;
/// Largest representable extent length in blocks.
pub const EXTENT_LEN_SATURATION: u16 = u16::MAX;

/// One file extent: a run of `len` blocks starting at block `block`.
///
/// A zero-length extent is the canonical empty slot: it occupies no blocks
/// and its block field must be zero (a nonzero block with a zero length is
/// a non-canonical, rejected record).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Extent {
    /// First block of the run.
    pub block: u32,
    /// Length of the run in blocks; zero marks the empty slot.
    pub len: u16,
}

/// One inode: mode, byte size, and the fixed extent array.
///
/// Constructed only through [`Inode::parse`] (validation) or
/// [`Inode::empty_file`]/[`Inode::empty_slot`] (format path), so no inode
/// value exists for a rejected record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    /// Mode: one of the INODE_MODE constants.
    pub mode: u8,
    /// File size in bytes (for directories: count of active entries).
    pub size: u32,
    /// Extent array; trailing entries are canonical zero extents.
    pub extents: [Extent; EXTENTS_PER_INODE],
}

impl Inode {
    /// A fresh free-slot inode (mode zero, everything canonical zero).
    // CEP:WHAT: Builds the canonical empty (free) inode record.
    // CEP:WHY: The format path writes canonical free slots so the strict parser accepts the freshly formatted table round-trip.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) constant init.
    // CEP:EVIDENCE: format-then-mount round-trip in tests/fs_tests.rs.
    // CEP:SECURITY: none; a constructed value, not parsed input.
    pub const fn empty_slot() -> Inode {
        Inode {
            mode: INODE_MODE_FREE,
            size: 0,
            extents: [Extent { block: 0, len: 0 }; EXTENTS_PER_INODE],
        }
    }

    /// A fresh file inode with no extents and size zero.
    // CEP:WHAT: Builds the canonical empty file inode.
    // CEP:WHY: create_file needs a validated initial record whose checksum encode/parse round-trips.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) constant init.
    // CEP:EVIDENCE: create_file scenario in tests/fs_tests.rs.
    // CEP:SECURITY: none; a constructed value.
    pub const fn empty_file() -> Inode {
        Inode {
            mode: INODE_MODE_FILE,
            size: 0,
            extents: [Extent { block: 0, len: 0 }; EXTENTS_PER_INODE],
        }
    }

    /// Total blocks covered by the extent array.
    // CEP:WHAT: Sums the extent lengths into the block capacity of the inode.
    // CEP:WHY: The write path bounds file blocks by the extent capacity and the parser checks size against it; the sum of four u16 lengths cannot overflow u32.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the sum is bounded by four times the u16 saturation, far below u32).
    // CEP:ASSUMES: extents are validated (in-geometry, non-overlapping) whenever the value came from parse.
    // CEP:COST: O(extents).
    // CEP:EVIDENCE: capacity checks in parse and the write path; Kani harness proof_inode_extents_validated.
    // CEP:SECURITY: derived from validated fields.
    pub fn capacity_blocks(&self) -> u32 {
        let mut total: u32 = 0;
        for extent in self.extents {
            total += extent.len as u32;
        }
        total
    }

    /// Total byte capacity of the extent array under a geometry.
    // CEP:WHAT: Multiplies the block capacity by the block size as u64.
    // CEP:WHY: The size check compares u32 sizes against a capacity that can exceed the u32 domain in extreme geometries; u64 arithmetic keeps the comparison exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over validated geometries.
    // CEP:ASSUMES: geometry validated (block size 64 to 512, block count at most 4096).
    // CEP:COST: O(extents) plus one multiply.
    // CEP:EVIDENCE: parse size validation; write path growth checks.
    // CEP:SECURITY: derived from validated fields.
    pub fn capacity_bytes(&self, geometry: &Geometry) -> u64 {
        self.capacity_blocks() as u64 * geometry.block_size as u64
    }

    /// Maps a file block offset to the absolute block covering it.
    ///
    /// Extents cover file blocks in array order; the walk accumulates
    /// lengths. Returns `None` when the offset is at or beyond the
    /// capacity.
    // CEP:ID: CS-d210
    // CEP:WHAT: Walks the extent list in order to resolve a file block offset to its absolute backing block.
    // CEP:WHY: design.md 6.3 file extents: reads and overwrites must address exactly the block the extent list assigns; the walk is the reference mapping the write path and read path share.
    // CEP:STATUS: complete
    // CEP:FAILURE: None for an offset at or beyond the extent capacity; never panics.
    // CEP:ASSUMES: The inode came from parse (extents validated), so a below-capacity offset is always covered by exactly one extent.
    // CEP:COST: O(extents) with early exit.
    // CEP:EVIDENCE: read/write scenarios in tests/fs_tests.rs.
    // CEP:SECURITY: The offset is an untrusted caller argument (threat model TM-2); the mapping is total and fails closed.
    pub fn extent_for_block(&self, file_block: u32) -> Option<u32> {
        let mut remaining = file_block;
        for extent in self.extents {
            if extent.len == 0 {
                continue;
            }
            let span = extent.len as u32;
            if remaining < span {
                return Some(extent.block + remaining);
            }
            remaining -= span;
        }
        None
    }

    /// Parses and validates one inode record from untrusted bytes.
    ///
    /// Validation order (documented and pinned by the Kani harness
    /// `proof_inode_extents_validated`): record length
    /// ([`BufferTooSmall`](FsError::BufferTooSmall)), mode and reserved
    /// bytes ([`GeometryInconsistent`](FsError::GeometryInconsistent)),
    /// checksum ([`BadChecksum`](FsError::BadChecksum)), canonical
    /// zero-extents and per-extent data-region bounds
    /// ([`ExtentOutOfRange`](FsError::ExtentOutOfRange), checked in array
    /// order), pairwise overlap
    /// ([`ExtentOverlap`](FsError::ExtentOverlap), checked in pair order),
    /// then size against the capacity
    /// ([`SizeExceedsCapacity`](FsError::SizeExceedsCapacity)). A free slot
    /// must be fully canonical zero after mode and checksum checks.
    // CEP:ID: CS-d211
    // CEP:WHAT: Validates and decodes one inode record, rejecting every malformed field in a documented order before any extent is trusted.
    // CEP:WHY: design.md 6.3 inode format and 6.4 malformed-filesystem handling: a forged inode could point I/O at metadata blocks or beyond the device (threat model TM-1); the strict order makes the rejection deterministic and provable.
    // CEP:STATUS: complete
    // CEP:FAILURE: BufferTooSmall, GeometryInconsistent, BadChecksum, ExtentOutOfRange, ExtentOverlap, or SizeExceedsCapacity per the documented order; never panics on any byte pattern.
    // CEP:ASSUMES: Extents hold only data-region blocks (block at or above the geometry data start), so no extent can alias the superblock, journal, bitmap, or inode table; free slots are canonical zero.
    // CEP:COST: O(extents) field reads plus a 30-byte checksum pass and six pairwise overlap checks.
    // CEP:EVIDENCE: forged-inode matrix in tests/fs_tests.rs; exact iff-acceptance in the Kani harness proof_inode_extents_validated.
    // CEP:SECURITY: Untrusted device bytes (threat model TM-1); validation is total and precedes every use.
    pub fn parse(bytes: &[u8], geometry: &Geometry) -> Result<Inode, FsError> {
        if bytes.len() < INODE_DISK_SIZE {
            return Err(FsError::BufferTooSmall);
        }
        let mode = bytes[INODE_MODE_OFF];
        if mode > INODE_MODE_MAX {
            return Err(FsError::GeometryInconsistent);
        }
        if bytes[INODE_RESERVED_OFF] != 0 {
            return Err(FsError::GeometryInconsistent);
        }
        let stored_checksum =
            read_u32_le(bytes, INODE_CHECKSUM_OFF).ok_or(FsError::BufferTooSmall)?;
        let covered = bytes
            .get(..INODE_CHECKSUM_SPAN)
            .ok_or(FsError::BufferTooSmall)?;
        if checksum_bytes(covered) != stored_checksum {
            return Err(FsError::BadChecksum);
        }
        let size = read_u32_le(bytes, INODE_SIZE_OFF).ok_or(FsError::BufferTooSmall)?;
        let mut extents = [Extent { block: 0, len: 0 }; EXTENTS_PER_INODE];
        for (slot, extent) in extents.iter_mut().enumerate() {
            let base = INODE_EXTENTS_OFF + slot * EXTENT_DISK_SIZE;
            let block = read_u32_le(bytes, base).ok_or(FsError::BufferTooSmall)?;
            let len = read_u16_le(bytes, base + EXTENT_BLOCK_OFF).ok_or(FsError::BufferTooSmall)?;
            if len == 0 && block != 0 {
                return Err(FsError::GeometryInconsistent);
            }
            if len > 0 {
                if block < geometry.data_start {
                    return Err(FsError::ExtentOutOfRange);
                }
                let end = block as u64 + len as u64;
                if end > geometry.block_count as u64 {
                    return Err(FsError::ExtentOutOfRange);
                }
            }
            *extent = Extent { block, len };
        }
        for left in 0..EXTENTS_PER_INODE {
            for right in (left + 1)..EXTENTS_PER_INODE {
                if extents_overlap(extents[left], extents[right]) {
                    return Err(FsError::ExtentOverlap);
                }
            }
        }
        let inode = Inode {
            mode,
            size,
            extents,
        };
        if mode == INODE_MODE_FREE {
            if inode.size != 0 || inode.capacity_blocks() != 0 {
                return Err(FsError::GeometryInconsistent);
            }
            return Ok(inode);
        }
        let capacity = inode.capacity_bytes(geometry);
        if inode.size as u64 > capacity {
            return Err(FsError::SizeExceedsCapacity);
        }
        Ok(inode)
    }

    /// Encodes the inode into a canonical 36-byte record with checksum.
    // CEP:ID: CS-d212
    // CEP:WHAT: Encodes mode, size, and the extent array at the named offsets and stores the checksum over the covered bytes.
    // CEP:WHY: The format path and the journaled write path both need the canonical image that parse accepts round-trip (design.md 6.3 checksums).
    // CEP:STATUS: complete
    // CEP:FAILURE: BufferTooSmall when the output slice is shorter than one record; never panics.
    // CEP:ASSUMES: The caller positions the slice at the inode slot; reserved bytes are written zero.
    // CEP:COST: O(record) field writes plus a 30-byte checksum pass.
    // CEP:EVIDENCE: encode/parse round-trip assertions in tests/fs_tests.rs.
    // CEP:SECURITY: The checksum protects the record against later corruption (ticket CEP-140 for the cryptographic limit).
    pub fn encode(&self, out: &mut [u8]) -> Result<(), FsError> {
        if out.len() < INODE_DISK_SIZE {
            return Err(FsError::BufferTooSmall);
        }
        out[INODE_MODE_OFF] = self.mode;
        out[INODE_RESERVED_OFF] = 0;
        write_u32_le(out, INODE_SIZE_OFF, self.size).ok_or(FsError::BufferTooSmall)?;
        for (slot, extent) in self.extents.iter().enumerate() {
            let base = INODE_EXTENTS_OFF + slot * EXTENT_DISK_SIZE;
            write_u32_le(out, base, extent.block).ok_or(FsError::BufferTooSmall)?;
            write_u16_le(out, base + EXTENT_BLOCK_OFF, extent.len)
                .ok_or(FsError::BufferTooSmall)?;
        }
        for byte in &mut out[INODE_PAD_START..INODE_DISK_SIZE] {
            *byte = 0;
        }
        let covered = out
            .get(..INODE_CHECKSUM_SPAN)
            .ok_or(FsError::BufferTooSmall)?;
        let checksum = checksum_bytes(covered);
        write_u32_le(out, INODE_CHECKSUM_OFF, checksum).ok_or(FsError::BufferTooSmall)?;
        Ok(())
    }

    /// Grows the extent list by one block for an append at `new_block`.
    ///
    /// Extends the last extent when the new block continues it and the
    /// u16 length is not saturated; otherwise takes the first canonical
    /// zero slot. Fails with [`ExtentFull`](FsError::ExtentFull) when no
    /// slot is free or the last extent cannot grow.
    // CEP:ID: CS-d213
    // CEP:WHAT: Computes the extent-list change of a one-block append, extending the last extent or taking a free slot.
    // CEP:WHY: design.md 6.3 file extents: appends must keep the list canonical, in-geometry, and non-overlapping; the policy (extend-else-new-slot) is deterministic so the write path stays provable.
    // CEP:STATUS: complete
    // CEP:FAILURE: ExtentFull when the array holds no canonical zero slot and the last extent either does not continue at new_block or is length-saturated; no mutation on failure.
    // CEP:ASSUMES: new_block is an allocated data-region block; the caller re-validates via encode and the mount-time parse.
    // CEP:COST: O(extents).
    // CEP:EVIDENCE: append scenarios and the extent-exhaustion scenario in tests/fs_tests.rs.
    // CEP:SECURITY: The block index is produced by the validated allocator (threat model TM-2 mitigated upstream).
    pub fn extend_for_append(&mut self, new_block: u32) -> Result<(), FsError> {
        let last = self.extents.iter().rposition(|extent| extent.len > 0);
        if let Some(index) = last {
            let extent = self.extents[index];
            let continues = extent.block as u64 + extent.len as u64 == new_block as u64;
            if continues && extent.len < EXTENT_LEN_SATURATION {
                self.extents[index].len += 1;
                return Ok(());
            }
        }
        let slot = self
            .extents
            .iter()
            .position(|extent| extent.len == 0 && extent.block == 0);
        let slot = match slot {
            Some(free_slot) => free_slot,
            None => return Err(FsError::ExtentFull),
        };
        self.extents[slot] = Extent {
            block: new_block,
            len: 1,
        };
        Ok(())
    }
}

// CEP:WHAT: Checks two nonzero extents for block-range overlap.
// CEP:WHY: design.md 6.3 file extents require non-overlapping extents within one inode so two file blocks never alias one device block; the half-open range test is the exact condition.
// CEP:STATUS: complete
// CEP:FAILURE: Returns true exactly when the half-open block ranges intersect; never panics.
// CEP:ASSUMES: Both extents passed the range validation (end block within the geometry), so the u64 sums below cannot overflow.
// CEP:COST: O(1) comparisons.
// CEP:EVIDENCE: overlap scenarios in tests/fs_tests.rs; pair-order rejection pinned by the Kani harness proof_inode_extents_validated.
// CEP:SECURITY: Guards against forged metadata aliasing (threat model TM-1).
fn extents_overlap(left: Extent, right: Extent) -> bool {
    if left.len == 0 || right.len == 0 {
        return false;
    }
    let left_end = left.block as u64 + left.len as u64;
    let right_end = right.block as u64 + right.len as u64;
    (left.block as u64) < right_end && (right.block as u64) < left_end
}
