// CEP:FILE: source/kernel/civ-fs/src/txn.rs
// CEP:WHAT: The transaction staging plumbing of the CIVfs facade: the packed inode-slot read and encode helpers, the staged bitmap copy, the StagedBlock staging buffer, and the journal transaction envelope (journal_append_txn stages BEGIN, the caller's WRITE ops, and COMMIT; stage_block_write loads one backing block, applies a patch on the stack copy, and journals the full new content).
// CEP:WHY: design.md 6.3 transaction semantics and metadata ordering: metadata and data updates are computed on stack-staged copies and journaled with their full new content before any in-place application, so every pre-COMMIT rejection leaves the backing byte-identical; splitting the plumbing from the facade keeps fs.rs inside the CEP-1 file bound without changing any behavior.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: read_inode returns InodeIndexInvalid, BackingTooSmall, or the Inode::parse rejections; encode_inode_slot and copy_staged_words return BufferTooSmall for short slices; journal_append_txn and stage_block_write propagate the journal append rejections (JournalFull, JournalSequenceStale, JournalNoCommit, BufferTooSmall) and the patch rejections; never panics.
// CEP:ASSUMES: Callers pass a validated geometry and pre-check the record budget against the journal layout capacity; a second stage of the same target accumulates patches (two WRITE records apply in order).
// CEP:COST: read_inode is one inode parse; the staging helpers are O(block size) copies; journal_append_txn is O(record size) per record; stage_block_write is O(block size) load and copy plus one record pass.
// CEP:EVIDENCE: the transactional-failure, crash-consistency, and forged-metadata scenarios in tests/fs_txn_tests.rs; Kani harness proof_journal_replay_crash_consistent pins the commit marker as the crash point of this envelope.
// CEP:SECURITY: The backing is untrusted device input (threat model TM-1) and every argument is untrusted caller input (TM-2): the backing is mutated solely through journal replay, staged copies never leak into the backing on rejection, and the staged contents come from validated structures only.

//! Transaction staging plumbing of the CIVfs facade.
//!
//! The facade (`fs`) owns the public mutation surface; this module owns the
//! shared envelope and staging mechanics those mutations are built from:
//! one [`journal_append_txn`] call per transaction (BEGIN, the caller's
//! WRITE ops, COMMIT) and zero or more [`stage_block_write`] calls per
//! journaled block (load, patch on the stack copy, append the full new
//! content).

use crate::error::FsError;
use crate::inode::{Inode, INODE_DISK_SIZE};
use crate::journal;
use crate::superblock::Geometry;

/// Largest staged block buffer (the model block-size bound).
pub const STAGED_BLOCK_SIZE: usize = crate::superblock::MAX_BLOCK_SIZE as usize;

/// Reads and validates one inode record from the table.
// CEP:ID: CS-d234
// CEP:WHAT: Parses one inode slot at its packed table location with the index bounds check.
// CEP:WHY: Every facade operation re-validates the untrusted inode record (threat model TM-1) instead of trusting a cache.
// CEP:STATUS: complete
// CEP:FAILURE: InodeIndexInvalid for an index outside the table; the Inode::parse rejections otherwise; BufferTooSmall for short spans; never panics.
// CEP:ASSUMES: the geometry is validated.
// CEP:COST: one inode parse.
// CEP:EVIDENCE: every facade read path in tests/fs_txn_tests.rs.
// CEP:SECURITY: untrusted bytes, re-validated per call.
pub(crate) fn read_inode(
    backing: &[u8],
    geometry: &Geometry,
    index: u32,
) -> Result<Inode, FsError> {
    if index >= geometry.inode_count {
        return Err(FsError::InodeIndexInvalid);
    }
    let (table_block, slot_off) = geometry.inode_location(index);
    let start = table_block as usize * geometry.block_bytes() + slot_off;
    let span = backing
        .get(start..start + INODE_DISK_SIZE)
        .ok_or(FsError::BackingTooSmall)?;
    Inode::parse(span, geometry)
}

/// Encodes one inode into a staged table block at its packed slot.
// CEP:WHAT: Writes the canonical record with checksum into the staged block slice at the slot offset.
// CEP:WHY: The journal block-write path patches whole blocks, so inode updates land as slot encodes inside the staged block copy.
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall when the slot does not fit the block (unreachable for packed slots); never panics.
// CEP:ASSUMES: the slot offset is a packed table location of a validated geometry.
// CEP:COST: O(record) encode.
// CEP:EVIDENCE: create and write scenarios in tests/fs_txn_tests.rs.
// CEP:SECURITY: writes the checksummed canonical record.
pub(crate) fn encode_inode_slot(
    block: &mut [u8],
    slot_off: usize,
    inode: &Inode,
) -> Result<(), FsError> {
    let slot = block
        .get_mut(slot_off..slot_off + INODE_DISK_SIZE)
        .ok_or(FsError::BufferTooSmall)?;
    inode.encode(slot)
}

/// Copies the staged bitmap words into a staged block.
// CEP:WHAT: Replaces the head of a staged block with the staged bitmap bytes.
// CEP:WHY: The append path journals the whole bitmap block; the staged words are the allocation-updated copy.
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall when the block slice is shorter than the words to copy.
// CEP:ASSUMES: the staged words head holds exactly the bitmap block content.
// CEP:COST: O(block size) copy.
// CEP:EVIDENCE: append scenarios in tests/fs_txn_tests.rs.
// CEP:SECURITY: copies staged bytes only.
pub(crate) fn copy_staged_words(
    block: &mut [u8],
    words: &[u8],
    count: usize,
) -> Result<(), FsError> {
    let target = block.get_mut(..count).ok_or(FsError::BufferTooSmall)?;
    let source = words.get(..count).ok_or(FsError::BufferTooSmall)?;
    target.copy_from_slice(source);
    Ok(())
}

/// A staged block copy: the running new content of one backing block.
#[derive(Copy, Clone)]
pub(crate) struct StagedBlock {
    /// The staged block bytes (block-size prefix used).
    pub(crate) buf: [u8; STAGED_BLOCK_SIZE],
    /// The backing block the buffer stages.
    pub(crate) block: u32,
    /// Whether the buffer holds this target's current content.
    pub(crate) valid: bool,
}

impl StagedBlock {
    /// A fresh (empty) staging buffer.
    // CEP:WHAT: Builds the empty staging state.
    // CEP:WHY: Each transaction stages at most a bounded number of block copies; the fresh state forces the first stage to load from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(buffer) zeroing.
    // CEP:EVIDENCE: staging discipline in tests/fs_txn_tests.rs.
    // CEP:SECURITY: stack memory only.
    pub(crate) fn fresh() -> StagedBlock {
        StagedBlock {
            buf: [0; STAGED_BLOCK_SIZE],
            block: 0,
            valid: false,
        }
    }
}

// CEP:ID: CS-d235
// CEP:WHAT: Runs one journaled transaction: appends the BEGIN record, runs the caller's write-op sequence (staging block copies and appending WRITE records), and appends the COMMIT marker.
// CEP:WHY: design.md 6.3 transaction semantics and metadata ordering: the BEGIN/OPS/COMMIT envelope with the COMMIT marker written before any in-place application is the durability contract every facade mutation shares.
// CEP:STATUS: complete
// CEP:FAILURE: the append rejections (JournalFull, JournalSequenceStale, JournalNoCommit, BufferTooSmall) propagate; any failure before COMMIT leaves the journal holding only an uncommitted prefix, which the caller resets.
// CEP:ASSUMES: The caller pre-checked the record budget against the layout capacity; the ops sequence appends only WRITE records.
// CEP:COST: O(record size) per record.
// CEP:EVIDENCE: every facade mutation in tests/fs_txn_tests.rs.
// CEP:SECURITY: the staged contents come from validated structures only (threat model TM-1 boundary at the callers).
pub(crate) fn journal_append_txn<F>(
    backing: &mut [u8],
    geometry: &Geometry,
    cursor: &mut journal::JournalCursor,
    seq: u32,
    ops: F,
) -> Result<(), FsError>
where
    F: FnOnce(&mut [u8], &mut journal::JournalCursor) -> Result<(), FsError>,
{
    let layout = journal::layout_for(geometry);
    let (offset, length) = journal::region_bounds(geometry);
    {
        let region = backing
            .get_mut(offset..offset + length)
            .ok_or(FsError::BufferTooSmall)?;
        journal::append_begin(region, &layout, cursor, seq)?;
    }
    ops(backing, cursor)?;
    let region = backing
        .get_mut(offset..offset + length)
        .ok_or(FsError::BufferTooSmall)?;
    journal::append_commit(region, &layout, cursor, seq)?;
    Ok(())
}

// CEP:ID: CS-d236
// CEP:WHAT: Stages one block write: loads the current block content into the staging buffer (unless already staged for the same target), applies the caller's patch, and appends the WRITE record carrying the patched content.
// CEP:WHY: design.md 6.3 metadata ordering: metadata updates (bitmap, inode table, directory) are computed on a stack copy and journaled with their full new content before any in-place application, keeping every rejection byte-identical in the backing.
// CEP:STATUS: complete
// CEP:FAILURE: BlockOutOfRange for a target whose span is missing; the patch rejections (DirFull, NameInvalid, insert or encode failures) propagate; the append rejections propagate; the staged copy is discarded on failure (no backing mutation).
// CEP:ASSUMES: The target is a valid block of the geometry; a second stage of the same target accumulates patches (two WRITE records apply in order).
// CEP:COST: O(block size) load and copy plus the record checksum pass.
// CEP:EVIDENCE: staging discipline and transactional failures in tests/fs_txn_tests.rs.
// CEP:SECURITY: stack-staged only; the backing is mutated solely through journal replay.
pub(crate) fn stage_block_write<F>(
    backing: &mut [u8],
    geometry: &Geometry,
    cursor: &mut journal::JournalCursor,
    seq: u32,
    staged: &mut StagedBlock,
    target: u32,
    patch: F,
) -> Result<(), FsError>
where
    F: FnOnce(&mut [u8]) -> Result<(), FsError>,
{
    let block_bytes = geometry.block_bytes();
    if !staged.valid || staged.block != target {
        let start = target as usize * block_bytes;
        let source = backing
            .get(start..start + block_bytes)
            .ok_or(FsError::BlockOutOfRange)?;
        staged.buf[..block_bytes].copy_from_slice(source);
        staged.block = target;
        staged.valid = true;
    }
    let block = staged
        .buf
        .get_mut(..block_bytes)
        .ok_or(FsError::BufferTooSmall)?;
    patch(block)?;
    let layout = journal::layout_for(geometry);
    let (offset, length) = journal::region_bounds(geometry);
    let region = backing
        .get_mut(offset..offset + length)
        .ok_or(FsError::BufferTooSmall)?;
    journal::append_write(
        region,
        &layout,
        cursor,
        seq,
        target,
        &staged.buf[..block_bytes],
    )
}
