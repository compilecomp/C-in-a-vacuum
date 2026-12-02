// CEP:FILE: source/kernel/civ-fs/src/fs.rs
// CEP:WHAT: The CIVfs facade over the validated modules: format (fresh superblock, metadata-marked bitmap, canonical inode table with the root directory inode and block, empty journal), mount (whole-structure validation before and after journal recovery, fail closed on any malformed field), and the transactional mutation core: create_file and write_file_block journal their full effect (BEGIN, block WRITEs, COMMIT) and apply in place only after the COMMIT marker is durable, plus read_file_block with bounds validation and directory lookup; the shared transaction envelope and block-staging plumbing live in txn.rs.
// CEP:WHY: design.md 6.3 transaction semantics and metadata ordering require one filesystem surface where every mutation is a journaled transaction whose crash point is exactly the COMMIT marker; design.md 6.4 malformed-filesystem handling and crash consistency make the whole on-disk structure untrusted (threat model TM-1), so mount validates the superblock, bitmap, inode table, extents against the bitmap, root-directory shape, and journal before the filesystem becomes usable.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: format returns GeometryInconsistent for impossible parameters, BackingTooSmall for a short backing, and BufferTooSmall for encode failures; mount returns every module's typed rejection (fail closed; a structurally invalid journal is rejected before any mutation, while a forged journal payload is caught by the post-recovery validation pass); create_file returns NameInvalid, NameDuplicate, InodeTableFull, DirFull, JournalFull, or the append and apply errors; write_file_block returns BufferTooSmall, InodeIndexInvalid, InodeNotFound, NotAFile, BlockOutOfRange, BitmapFull, ExtentFull, JournalFull, or the apply errors; read_file_block returns BufferTooSmall, InodeIndexInvalid, InodeNotFound, NotAFile, or BlockOutOfRange; append-phase failures leave the backing byte-identical (the journal is reset and staged changes discarded); never panics.
// CEP:ASSUMES: One mounted instance per backing at a time (borrow-enforced); every mutation is a single transaction that fits the whole journal region (the model applies an eager checkpoint: recover resets the region after each commit); inode allocation is a free-slot scan of the fixed table (no inode bitmap); the directory inode size field counts active entries and grows with create_file (advisory: the insert bound is the slot scan, and parse bounds the field by the block byte capacity); mount-time recovery may mutate the backing (replay and repair) before the post-recovery validation can reject a forged journal payload, so full mount transactionality is the shadow-paging increment of ticket CEP-139.
// CEP:COST: format is O(backing bytes) zeroing plus O(block count) bitmap bits; mount is O(block count) bitmap validation plus O(inode table) parses with the extent cross-check plus two journal scans; create_file is O(inode table) slot scan plus the directory scan plus the journal pass; write_file_block is O(record size) per journaled block plus the bitmap revolution bound for the allocation; read_file_block is one inode parse plus one block copy.
// CEP:EVIDENCE: the transactional-core, crash-consistency, and forged-metadata scenarios in tests/fs_tests.rs and tests/fs_txn_tests.rs; Kani harness proof_journal_replay_crash_consistent pins the commit marker as the crash point of this core.
// CEP:SECURITY: Every byte of the backing is untrusted device input (threat model TM-1) and every argument is untrusted caller input (TM-2): all reads re-parse and re-validate, mutations stage on the stack and journal before applying, and every failure is a typed rejection.

//! The CIVfs facade: format, mount, and the transactional mutation core.

use crate::bitmap::{self, BitmapState};
use crate::dir;
use crate::error::FsError;
use crate::inode::{
    Extent, Inode, INODE_DISK_SIZE, INODE_MODE_DIR, INODE_MODE_FILE, INODE_MODE_FREE,
};
use crate::journal;
use crate::superblock::{self, Geometry, JOURNAL_FIXED_START};
use crate::txn::{
    copy_staged_words, encode_inode_slot, journal_append_txn, read_inode, stage_block_write,
    StagedBlock, STAGED_BLOCK_SIZE,
};

/// Index of the root directory inode (the first table slot).
pub const ROOT_INODE_INDEX: u32 = 0;
/// Extent length in blocks of the one-block root directory.
pub const ROOT_DIR_EXTENT_LEN: u16 = 1;
/// Records of one transaction besides its WRITE ops (BEGIN and COMMIT).
pub const TXN_FIXED_RECORDS: usize = 2;
/// WRITE ops of the append path (bitmap, inode table, data).
pub const APPEND_TXN_WRITE_OPS: usize = 3;
/// WRITE ops of the create path for the directory block.
pub const CREATE_TXN_DIR_OPS: usize = 1;
/// WRITE op count of one inode-table patch.
pub const INODE_TXN_OPS: usize = 1;
/// WRITE op count of one data-block payload.
pub const DATA_TXN_OPS: usize = 1;

/// Format parameters of a fresh CIVFS.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FormatParams {
    /// Block size in bytes (power of two, 64 to 512).
    pub block_size: u16,
    /// Total block count.
    pub block_count: u32,
    /// Fixed inode table slot count.
    pub inode_count: u32,
    /// Journal length in blocks.
    pub journal_blocks: u32,
}

/// A mounted CIVFS over a caller-provided backing store.
///
/// The struct borrows the whole backing mutably, so one instance per
/// backing at a time is borrow-enforced. All reads re-parse the on-disk
/// record through the validating codecs (no trusted caches), and all
/// mutations are journaled transactions: BEGIN, WRITE records carrying
/// the full new block contents, COMMIT, then the in-place application
/// through journal recovery. The crash point of a mutation is exactly
/// the COMMIT marker: before it a crash discards the transaction, after
/// it a crash replays the exact writes.
#[derive(Debug)]
pub struct CivFs<'a> {
    backing: &'a mut [u8],
    geometry: Geometry,
    jcursor: journal::JournalCursor,
    bitmap: BitmapState,
}

/// Formats a fresh CIVFS into a caller-provided backing.
///
/// Validates the parameters, zeroes the backing, encodes the checksummed
/// superblock, marks the metadata and root-directory blocks allocated in
/// the bitmap, writes the canonical root-directory inode, and leaves the
/// journal region empty. The written image is exactly what [`mount`]
/// accepts.
///
/// Cost: O(backing bytes) zeroing plus O(block count) bitmap bit sets.
// CEP:ID: CS-d225
// CEP:WHAT: Formats a fresh CIVFS into a caller-provided backing: validates the parameters, zeroes the backing, encodes the checksummed superblock, marks the metadata and root-directory blocks allocated in the bitmap, writes the canonical inode table with the root directory inode, and leaves the journal region empty.
// CEP:WHY: design.md 6.3 on-disk format, superblock, allocation bitmap, inode format, directory format, and journaling: a fresh image must be exactly what mount's strict validators accept, round-trip.
// CEP:STATUS: complete
// CEP:FAILURE: GeometryInconsistent for impossible parameters (the geometry_from_parts contract); BackingTooSmall for a backing shorter than block_count times block_size; the bitmap and encode paths contribute BlockOutOfRange and BufferTooSmall (unreachable for validated parameters); never panics.
// CEP:ASSUMES: The journal occupies the fixed start; the root directory inode is table slot zero with one one-block extent at the first data block; the root directory block is pre-allocated in the bitmap.
// CEP:COST: O(backing bytes) zeroing, O(block count) bitmap bit sets, O(record) root inode encode; the table slots stay canonical zero from the backing zeroing.
// CEP:EVIDENCE: format-then-mount round-trip and geometry assertions in tests/fs_tests.rs.
// CEP:SECURITY: Writes only; the written image is the root of the mount validation chain (threat model TM-1 boundary).
pub fn format(backing: &mut [u8], params: FormatParams) -> Result<Geometry, FsError> {
    let geometry = superblock::geometry_from_parts(
        params.block_size,
        params.block_count,
        params.inode_count,
        JOURNAL_FIXED_START,
        params.journal_blocks,
    )?;
    let total_bytes = geometry.block_count as u64 * geometry.block_size as u64;
    if total_bytes > backing.len() as u64 {
        return Err(FsError::BackingTooSmall);
    }
    for byte in backing.iter_mut() {
        *byte = 0;
    }
    superblock::encode(&geometry, backing)?;
    let block_bytes = geometry.block_bytes();
    let bitmap_offset = geometry.bitmap_block as usize * block_bytes;
    let bitmap_span = backing
        .get_mut(bitmap_offset..bitmap_offset + block_bytes)
        .ok_or(FsError::BackingTooSmall)?;
    let root_dir_block = geometry.data_start;
    let reserved_end = root_dir_block + ROOT_DIR_EXTENT_LEN as u32;
    for bit in 0..reserved_end {
        bitmap::set(bitmap_span, geometry.block_count, bit)?;
    }
    let mut root = Inode::empty_slot();
    root.mode = INODE_MODE_DIR;
    root.extents[0] = Extent {
        block: root_dir_block,
        len: ROOT_DIR_EXTENT_LEN,
    };
    let mut record = [0; INODE_DISK_SIZE];
    root.encode(&mut record)?;
    let root_offset = geometry.inode_table_start as usize * block_bytes;
    let root_slot = backing
        .get_mut(root_offset..root_offset + INODE_DISK_SIZE)
        .ok_or(FsError::BackingTooSmall)?;
    for (offset, &byte) in record.iter().enumerate() {
        root_slot[offset] = byte;
    }
    Ok(geometry)
}

// CEP:ID: CS-d226
// CEP:WHAT: Validates the whole on-disk structure (bitmap, inode table with the extent-to-bitmap cross-check, root-directory inode shape, root directory block) over an immutable backing and returns the exact free-block count.
// CEP:WHY: design.md 6.4 malformed-filesystem handling and threat model TM-1: no structure is trusted before validation; the cross-check closes the forged-inode-claims-free-blocks window with the typed NotAllocated rejection.
// CEP:STATUS: complete
// CEP:FAILURE: every module rejection plus NotAllocated for an extent block whose bitmap bit is clear, GeometryInconsistent for a root inode that is not a one-extent one-block directory, and BufferTooSmall for short spans; never panics.
// CEP:ASSUMES: The geometry is already validated (parse succeeded); the backing covers the geometry.
// CEP:COST: O(block count) bitmap validation plus O(inode table) parses with O(extent blocks) bitmap probes plus the directory block scan.
// CEP:EVIDENCE: forged-metadata mount matrix in tests/fs_tests.rs (superblock and inode arms) and tests/fs_txn_tests.rs (journal replay arms).
// CEP:SECURITY: Read-only over untrusted bytes; fail closed on the first malformed field in the documented order (bitmap, inode table, root shape, root directory block).
fn validate_metadata(backing: &[u8], geometry: &Geometry) -> Result<u32, FsError> {
    let block_bytes = geometry.block_bytes();
    let bitmap_offset = geometry.bitmap_block as usize * block_bytes;
    let bitmap_span = backing
        .get(bitmap_offset..bitmap_offset + block_bytes)
        .ok_or(FsError::BackingTooSmall)?;
    let free_count = bitmap::validate(bitmap_span, geometry.block_count, geometry.data_start)?;
    for index in 0..geometry.inode_count {
        let inode = read_inode(backing, geometry, index)?;
        for extent in inode.extents {
            for block in extent.block..extent.block + extent.len as u32 {
                if !bitmap::test(bitmap_span, geometry.block_count, block)? {
                    return Err(FsError::NotAllocated);
                }
            }
        }
        if index == ROOT_INODE_INDEX {
            if inode.mode != INODE_MODE_DIR {
                return Err(FsError::GeometryInconsistent);
            }
            let one_block_dir =
                inode.extents[0].len == ROOT_DIR_EXTENT_LEN && inode.capacity_blocks() == 1;
            if !one_block_dir {
                return Err(FsError::GeometryInconsistent);
            }
        }
    }
    let root = read_inode(backing, geometry, ROOT_INODE_INDEX)?;
    let root_block = root.extents[0].block as usize * block_bytes;
    let dir_span = backing
        .get(root_block..root_block + block_bytes)
        .ok_or(FsError::BackingTooSmall)?;
    dir::parse_block(dir_span, geometry)?;
    Ok(free_count)
}

/// Mounts a backing store after whole-structure validation.
///
/// Parses and validates the superblock, validates every structure
/// (pre-recovery), recovers the journal (replaying committed transactions
/// and repairing the region), and re-validates the post-recovery
/// structure before constructing the facade. Every malformed field is a
/// typed rejection; mount is the trust boundary (threat model TM-1).
///
/// Cost: the validate pass twice plus two journal scans.
// CEP:ID: CS-d227
// CEP:WHAT: Mounts a backing store: parses and validates the superblock, validates the whole structure (pre-recovery), recovers the journal (replaying committed transactions and repairing the region), and re-validates the post-recovery structure before constructing the facade state.
// CEP:WHY: design.md 6.3 mount and crash recovery plus design.md 6.4 malformed-filesystem handling: mount is the trust boundary, pre-existing corruption is rejected before any mutation, committed journal transactions are replayed, and a forged journal payload (which recovery applies) is caught by the post-recovery pass (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: every module's typed rejection; ReplayMismatch for a structurally invalid journal (rejected before any mutation); the post-recovery validation repeats the pre-recovery rejections and can observe a backing already mutated by a forged replay (the documented shadow-paging limit, ticket CEP-139); never panics.
// CEP:ASSUMES: One instance per backing (borrow-enforced); the journal sequence generation restarts from the recovery report.
// CEP:COST: the validate_metadata pass twice plus two journal scans and payload copies.
// CEP:EVIDENCE: mount fail-closed scenarios in tests/fs_tests.rs and crash-recovery scenarios in tests/fs_txn_tests.rs.
// CEP:SECURITY: The whole backing is untrusted (threat model TM-1); fail closed on any malformed field.
pub fn mount(backing: &mut [u8]) -> Result<CivFs<'_>, FsError> {
    let geometry = superblock::parse(backing)?;
    validate_metadata(backing, &geometry)?;
    let report = journal::recover(backing, &geometry)?;
    let free_count = validate_metadata(backing, &geometry)?;
    Ok(CivFs {
        backing,
        geometry,
        jcursor: journal::fresh_cursor(report.next_seq),
        bitmap: BitmapState {
            cursor: geometry.data_start,
            free_count,
        },
    })
}

impl<'a> CivFs<'a> {
    /// The validated geometry of this mount.
    // CEP:WHAT: Returns the mount's validated geometry by reference.
    // CEP:WHY: Callers (and tests) need the region map without re-parsing the superblock.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: the mount succeeded.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: geometry assertions in tests/fs_tests.rs.
    // CEP:SECURITY: read-only derived state.
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// The exact free-block count of the mounted bitmap state.
    // CEP:WHAT: Returns the exact free-block count.
    // CEP:WHY: Free-space management (design.md 6.3) is observable for accounting tests and callers.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: the mount succeeded.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: conservation assertions in tests/fs_txn_tests.rs.
    // CEP:SECURITY: read-only derived state.
    pub fn free_blocks(&self) -> u32 {
        self.bitmap.free_count
    }

    /// The byte size of one file inode.
    // CEP:WHAT: Parses one inode and returns its byte size.
    // CEP:WHY: File size observability for the write path's size accounting tests.
    // CEP:STATUS: complete
    // CEP:FAILURE: InodeIndexInvalid, InodeNotFound, NotAFile, or the parse rejections; never panics.
    // CEP:ASSUMES: the mount succeeded.
    // CEP:COST: one inode parse.
    // CEP:EVIDENCE: size-growth assertions in tests/fs_txn_tests.rs.
    // CEP:SECURITY: re-validates the untrusted record on every call (threat model TM-1).
    pub fn file_size(&self, inode_index: u32) -> Result<u32, FsError> {
        let inode = read_inode(self.backing, &self.geometry, inode_index)?;
        if inode.mode == INODE_MODE_FREE {
            return Err(FsError::InodeNotFound);
        }
        if inode.mode != INODE_MODE_FILE {
            return Err(FsError::NotAFile);
        }
        Ok(inode.size)
    }

    /// Looks up one name in the root directory.
    // CEP:ID: CS-d228
    // CEP:WHAT: Re-parses the root inode and directory block and runs the exact linear lookup for a validated name.
    // CEP:WHY: design.md 6.3 directory format lookup at the facade: names are untrusted (threat model TM-2) and the block is re-read per call instead of cached (TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: NameInvalid for a malformed name; the root parse and span rejections otherwise (the mount guarantees the root shape); never panics.
    // CEP:ASSUMES: the mount succeeded.
    // CEP:COST: one inode parse plus one directory scan.
    // CEP:EVIDENCE: lookup scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: untrusted name and untrusted block bytes, re-validated per call.
    pub fn dir_lookup(&self, name: &[u8]) -> Result<Option<u32>, FsError> {
        let root = read_inode(self.backing, &self.geometry, ROOT_INODE_INDEX)?;
        let block_bytes = self.geometry.block_bytes();
        let start = root.extents[0].block as usize * block_bytes;
        let dir_span = self
            .backing
            .get(start..start + block_bytes)
            .ok_or(FsError::BackingTooSmall)?;
        dir::lookup(dir_span, &self.geometry, name)
    }

    /// Creates a file: one journaled transaction writing the updated
    /// directory block and the updated inode-table block(s).
    ///
    /// Fails transactionally: any append-phase failure resets the journal
    /// and leaves the backing byte-identical.
    // CEP:ID: CS-d229
    // CEP:WHAT: Validates the name, the duplicate, the free inode slot, and the record budget, then journals the directory-block and inode-table-block writes as one transaction and applies them after the COMMIT marker.
    // CEP:WHY: design.md 6.3 transaction semantics: file creation is a metadata mutation that must survive a crash exactly at the COMMIT marker; the staged-block discipline keeps every intermediate state off the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: NameInvalid, NameDuplicate, InodeTableFull, DirFull, or JournalFull (pre-checked) before or during journaling with the journal reset and no backing mutation; the apply rejections propagate after the COMMIT marker; never panics.
    // CEP:ASSUMES: One transaction fits the journal region (pre-checked against the layout capacity); the root directory size counts active entries.
    // CEP:COST: O(inode table) slot scan plus the directory scan plus the journal pass.
    // CEP:EVIDENCE: create-then-write scenarios and transactional failure scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: untrusted name and untrusted metadata bytes, re-validated per call (threat model TM-1, TM-2).
    pub fn create_file(&mut self, name: &[u8]) -> Result<u32, FsError> {
        dir::pad_name(name)?;
        let root = read_inode(self.backing, &self.geometry, ROOT_INODE_INDEX)?;
        let block_bytes = self.geometry.block_bytes();
        let dir_start = root.extents[0].block as usize * block_bytes;
        {
            let dir_span = self
                .backing
                .get(dir_start..dir_start + block_bytes)
                .ok_or(FsError::BackingTooSmall)?;
            if dir::lookup(dir_span, &self.geometry, name)?.is_some() {
                return Err(FsError::NameDuplicate);
            }
        }
        let mut new_index: Option<u32> = None;
        for index in 0..self.geometry.inode_count {
            let inode = read_inode(self.backing, &self.geometry, index)?;
            if inode.mode == INODE_MODE_FREE {
                new_index = Some(index);
                break;
            }
        }
        let new_index = match new_index {
            Some(index) => index,
            None => return Err(FsError::InodeTableFull),
        };
        let new_inode = Inode::empty_file();
        let mut updated_root = root;
        updated_root.size += 1;
        let dir_block = root.extents[0].block;
        let (root_table_block, root_slot_off) = self.geometry.inode_location(ROOT_INODE_INDEX);
        let (new_table_block, new_slot_off) = self.geometry.inode_location(new_index);
        let inode_writes = if root_table_block == new_table_block {
            INODE_TXN_OPS
        } else {
            INODE_TXN_OPS + INODE_TXN_OPS
        };
        let layout = journal::layout_for(&self.geometry);
        let needed = TXN_FIXED_RECORDS + CREATE_TXN_DIR_OPS + inode_writes;
        if needed > layout.capacity {
            return Err(FsError::JournalFull);
        }
        let seq = self.jcursor.next_seq;
        let geometry = self.geometry;
        let mut staged = StagedBlock::fresh();
        let append = journal_append_txn(
            self.backing,
            &geometry,
            &mut self.jcursor,
            seq,
            |backing, cursor| {
                stage_block_write(
                    backing,
                    &geometry,
                    cursor,
                    seq,
                    &mut staged,
                    dir_block,
                    |block| dir::insert(block, &geometry, name, new_index),
                )?;
                stage_block_write(
                    backing,
                    &geometry,
                    cursor,
                    seq,
                    &mut staged,
                    new_table_block,
                    |block| encode_inode_slot(block, new_slot_off, &new_inode),
                )?;
                stage_block_write(
                    backing,
                    &geometry,
                    cursor,
                    seq,
                    &mut staged,
                    root_table_block,
                    |block| encode_inode_slot(block, root_slot_off, &updated_root),
                )?;
                Ok(())
            },
        );
        if let Err(error) = append {
            self.reset_journal();
            return Err(error);
        }
        let report = journal::recover(self.backing, &self.geometry)?;
        self.jcursor = journal::fresh_cursor(report.next_seq);
        Ok(new_index)
    }

    /// The transactional core: writes one file block.
    ///
    /// An overwrite of an existing extent block journals the data block
    /// (plus the inode block when the size grows); an append at the
    /// capacity edge allocates one block and journals the bitmap block,
    /// the inode block, and the data block. The COMMIT marker is the
    /// crash point: before it, nothing is applied; after it, recovery
    /// replays the exact writes.
    // CEP:ID: CS-d230
    // CEP:WHAT: Validates the buffer, inode, and offset, then dispatches to the append path (allocation plus three journaled block writes) or the overwrite path (one or two journaled block writes), each applied after the COMMIT marker through recovery.
    // CEP:WHY: design.md 6.3 transaction semantics, metadata ordering, and crash recovery: the write path is the model's full mutation whose atomicity, durability, and crash point the tests and the journal harness pin.
    // CEP:STATUS: complete
    // CEP:FAILURE: BufferTooSmall for a data length other than the block size; InodeIndexInvalid, InodeNotFound, NotAFile; BlockOutOfRange for an offset beyond the append edge (no holes); the path errors (BitmapFull, ExtentFull, JournalFull) and the append failures with the journal reset and a byte-identical backing; never panics.
    // CEP:ASSUMES: One transaction fits the journal region (pre-checked per path); the bitmap allocator state stays consistent with the on-disk bitmap through the staged-copy discipline.
    // CEP:COST: O(record size) per journaled block plus the bitmap revolution bound for the allocation.
    // CEP:EVIDENCE: transactional-core scenarios and crash-consistency scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: untrusted arguments and untrusted metadata bytes, re-validated per call (threat model TM-1, TM-2).
    pub fn write_file_block(
        &mut self,
        inode_index: u32,
        file_block: u32,
        data: &[u8],
    ) -> Result<(), FsError> {
        let block_bytes = self.geometry.block_bytes();
        if data.len() != block_bytes {
            return Err(FsError::BufferTooSmall);
        }
        let inode = read_inode(self.backing, &self.geometry, inode_index)?;
        if inode.mode == INODE_MODE_FREE {
            return Err(FsError::InodeNotFound);
        }
        if inode.mode != INODE_MODE_FILE {
            return Err(FsError::NotAFile);
        }
        let capacity = inode.capacity_blocks();
        if file_block > capacity {
            return Err(FsError::BlockOutOfRange);
        }
        if file_block == capacity {
            self.append_file_block(inode_index, inode, file_block, data)
        } else {
            self.overwrite_file_block(inode_index, inode, file_block, data)
        }
    }

    /// Reads one file block into the caller buffer after full validation.
    // CEP:ID: CS-d231
    // CEP:WHAT: Validates the output buffer, the inode, and the file block offset, then copies the extent-mapped backing block into the buffer.
    // CEP:WHY: design.md 6.3 file extents and 6.4 malformed-filesystem handling: reads fail closed on every untrusted argument and re-validate the inode record before any byte is returned.
    // CEP:STATUS: complete
    // CEP:FAILURE: BufferTooSmall for an output length other than the block size; InodeIndexInvalid, InodeNotFound, NotAFile, BlockOutOfRange for an offset at or beyond the capacity; never panics.
    // CEP:ASSUMES: the mount succeeded.
    // CEP:COST: one inode parse plus one block copy.
    // CEP:EVIDENCE: read scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: untrusted arguments and untrusted metadata, re-validated per call (threat model TM-1, TM-2).
    pub fn read_file_block(
        &mut self,
        inode_index: u32,
        file_block: u32,
        out: &mut [u8],
    ) -> Result<(), FsError> {
        let block_bytes = self.geometry.block_bytes();
        if out.len() != block_bytes {
            return Err(FsError::BufferTooSmall);
        }
        let inode = read_inode(self.backing, &self.geometry, inode_index)?;
        if inode.mode == INODE_MODE_FREE {
            return Err(FsError::InodeNotFound);
        }
        if inode.mode != INODE_MODE_FILE {
            return Err(FsError::NotAFile);
        }
        let capacity = inode.capacity_blocks();
        if file_block >= capacity {
            return Err(FsError::BlockOutOfRange);
        }
        let target = match inode.extent_for_block(file_block) {
            Some(target) => target,
            None => return Err(FsError::GeometryInconsistent),
        };
        let start = target as usize * block_bytes;
        let source = self
            .backing
            .get(start..start + block_bytes)
            .ok_or(FsError::BackingTooSmall)?;
        out.copy_from_slice(source);
        Ok(())
    }

    /// Append path: allocate one block, extend the extent list, journal
    /// the bitmap, inode, and data blocks.
    // CEP:ID: CS-d232
    // CEP:WHAT: Allocates one block on a staged copy of the bitmap, extends the inode's extent list, journals the staged bitmap block, the patched inode-table block, and the data block, applies through recovery, and adopts the staged allocator state.
    // CEP:WHY: design.md 6.3 free-space management, file extents, and metadata ordering: the allocation and the inode growth become durable atomically with the data write at the COMMIT marker.
    // CEP:STATUS: complete
    // CEP:FAILURE: BitmapFull when no block is free; ExtentFull when the extent list cannot represent the growth; JournalFull (pre-checked); the append failures reset the journal and discard the staged bitmap and inode changes; never panics.
    // CEP:ASSUMES: The inode was re-validated by write_file_block; the staged bitmap copy carries the exact on-disk content.
    // CEP:COST: the bitmap revolution bound plus three record passes.
    // CEP:EVIDENCE: append scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: staged-copy discipline keeps rejections byte-identical (threat model TM-1, TM-2).
    fn append_file_block(
        &mut self,
        inode_index: u32,
        inode: Inode,
        file_block: u32,
        data: &[u8],
    ) -> Result<(), FsError> {
        let block_bytes = self.geometry.block_bytes();
        let bitmap_offset = self.geometry.bitmap_block as usize * block_bytes;
        let mut staged_words = [0; STAGED_BLOCK_SIZE];
        {
            let bitmap_span = self
                .backing
                .get(bitmap_offset..bitmap_offset + block_bytes)
                .ok_or(FsError::BackingTooSmall)?;
            staged_words[..block_bytes].copy_from_slice(bitmap_span);
        }
        let mut staged_bitmap = self.bitmap;
        let new_block = match bitmap::alloc(
            &mut staged_words,
            self.geometry.block_count,
            &mut staged_bitmap,
            self.bitmap.cursor,
        ) {
            Some(block) => block,
            None => return Err(FsError::BitmapFull),
        };
        let mut staged_inode = inode;
        staged_inode.extend_for_append(new_block)?;
        let end = (file_block as u64 + 1) * block_bytes as u64;
        if end > staged_inode.size as u64 {
            staged_inode.size = end as u32;
        }
        let layout = journal::layout_for(&self.geometry);
        let needed = TXN_FIXED_RECORDS + APPEND_TXN_WRITE_OPS;
        if needed > layout.capacity {
            return Err(FsError::JournalFull);
        }
        let (table_block, slot_off) = self.geometry.inode_location(inode_index);
        let seq = self.jcursor.next_seq;
        let geometry = self.geometry;
        let mut staged = StagedBlock::fresh();
        let append = journal_append_txn(
            self.backing,
            &geometry,
            &mut self.jcursor,
            seq,
            |backing, cursor| {
                stage_block_write(
                    backing,
                    &geometry,
                    cursor,
                    seq,
                    &mut staged,
                    geometry.bitmap_block,
                    |block| copy_staged_words(block, &staged_words, geometry.block_bytes()),
                )?;
                stage_block_write(
                    backing,
                    &geometry,
                    cursor,
                    seq,
                    &mut staged,
                    table_block,
                    |block| encode_inode_slot(block, slot_off, &staged_inode),
                )?;
                let (offset, length) = journal::region_bounds(&geometry);
                let region = backing
                    .get_mut(offset..offset + length)
                    .ok_or(FsError::BufferTooSmall)?;
                journal::append_write(region, &layout, cursor, seq, new_block, data)?;
                Ok(())
            },
        );
        if let Err(error) = append {
            self.reset_journal();
            return Err(error);
        }
        self.bitmap = staged_bitmap;
        let report = journal::recover(self.backing, &self.geometry)?;
        self.jcursor = journal::fresh_cursor(report.next_seq);
        Ok(())
    }

    /// Overwrite path: journal the data block (and the inode block when
    /// the logical size grows).
    // CEP:ID: CS-d233
    // CEP:WHAT: Maps the file block offset through the extent list, journals the data payload and (when the size grows) the patched inode-table block, and applies through recovery.
    // CEP:WHY: design.md 6.3 file extents and transaction semantics: even overwrites flow through the journal so the crash point of every mutation is the COMMIT marker.
    // CEP:STATUS: complete
    // CEP:FAILURE: GeometryInconsistent if the validated extent map fails to cover an in-capacity offset (defensive); JournalFull (pre-checked); the append failures reset the journal; never panics.
    // CEP:ASSUMES: The inode was re-validated by write_file_block and the offset is below the capacity.
    // CEP:COST: one or two record passes.
    // CEP:EVIDENCE: overwrite scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: untrusted arguments, re-validated per call (threat model TM-1, TM-2).
    fn overwrite_file_block(
        &mut self,
        inode_index: u32,
        inode: Inode,
        file_block: u32,
        data: &[u8],
    ) -> Result<(), FsError> {
        let block_bytes = self.geometry.block_bytes();
        let target = match inode.extent_for_block(file_block) {
            Some(target) => target,
            None => return Err(FsError::GeometryInconsistent),
        };
        let mut staged_inode = inode;
        let end = (file_block as u64 + 1) * block_bytes as u64;
        if end > staged_inode.size as u64 {
            staged_inode.size = end as u32;
        }
        let inode_changed = staged_inode.size != inode.size;
        let layout = journal::layout_for(&self.geometry);
        let needed =
            TXN_FIXED_RECORDS + DATA_TXN_OPS + if inode_changed { INODE_TXN_OPS } else { 0 };
        if needed > layout.capacity {
            return Err(FsError::JournalFull);
        }
        let (table_block, slot_off) = self.geometry.inode_location(inode_index);
        let seq = self.jcursor.next_seq;
        let geometry = self.geometry;
        let mut staged = StagedBlock::fresh();
        let append = journal_append_txn(
            self.backing,
            &geometry,
            &mut self.jcursor,
            seq,
            |backing, cursor| {
                let (offset, length) = journal::region_bounds(&geometry);
                let region = backing
                    .get_mut(offset..offset + length)
                    .ok_or(FsError::BufferTooSmall)?;
                journal::append_write(region, &layout, cursor, seq, target, data)?;
                if inode_changed {
                    stage_block_write(
                        backing,
                        &geometry,
                        cursor,
                        seq,
                        &mut staged,
                        table_block,
                        |block| encode_inode_slot(block, slot_off, &staged_inode),
                    )?;
                }
                Ok(())
            },
        );
        if let Err(error) = append {
            self.reset_journal();
            return Err(error);
        }
        let report = journal::recover(self.backing, &self.geometry)?;
        self.jcursor = journal::fresh_cursor(report.next_seq);
        Ok(())
    }

    /// Resets the journal region to empty (append-failure rollback).
    // CEP:WHAT: Zeroes the journal region and closes the cursor state after a failed append sequence.
    // CEP:WHY: Transactional rejections must leave the backing byte-identical: a partially appended transaction is uncommitted, so discarding it is the documented crash semantics.
    // CEP:STATUS: complete
    // CEP:FAILURE: none for a mounted geometry (a missing span is skipped defensively); never panics.
    // CEP:ASSUMES: the mount succeeded and no COMMIT marker was written since the last reset.
    // CEP:COST: O(region length) fill.
    // CEP:EVIDENCE: transactional failure scenarios in tests/fs_txn_tests.rs.
    // CEP:SECURITY: writes zeros only.
    fn reset_journal(&mut self) {
        let (offset, length) = journal::region_bounds(&self.geometry);
        if let Some(region) = self.backing.get_mut(offset..offset + length) {
            let layout = journal::layout_for(&self.geometry);
            journal::reset(region, &layout, &mut self.jcursor);
        }
    }
}
