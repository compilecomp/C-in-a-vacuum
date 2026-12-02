// CEP:FILE: source/kernel/civ-fs/src/error.rs
// CEP:WHAT: The closed FsError taxonomy for the CIVFS model covering every failure mode of the superblock codec, the allocation bitmap, the inode table, the directory codec, the write-ahead journal, and the filesystem facade.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; design.md 6.4 malformed-filesystem handling and crash consistency demand that every rejected on-disk field and every rejected caller argument (threat model TM-1 and TM-2) is nameable at call sites and in proofs instead of panicking or silently accepting.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path; Display never panics and never allocates.
// CEP:ASSUMES: The variant set is total over the declared failure modes of the CIVFS model; new failure modes require a new variant plus a registry update.
// CEP:COST: O(1) construction; Display is O(message length), longest message below 48 bytes; no allocation.
// CEP:EVIDENCE: Display assertions in tests/fs_tests.rs; every variant is forced by at least one adversarial scenario in the test matrix.
// CEP:SECURITY: Error values leak no backing-store contents beyond the failing index or name length (threat model TM-1, TM-2); messages are fixed strings.

//! Failure modes of the CIVFS model.

use core::fmt;

/// Every failure the CIVFS model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: a new failure mode requires a new variant plus a Rosetta registry
/// update (design.md 0.3 completeness rule).
// CEP:WHAT: Defines the closed error taxonomy of the CIVFS model.
// CEP:WHY: One total error enum makes every superblock, bitmap, inode, directory, journal, and facade failure nameable at call sites and in Kani proofs, satisfying the bounded-failure law and design.md 6.4 malformed-filesystem handling.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message below 48 bytes); no allocation.
// CEP:EVIDENCE: every variant is exercised by tests/fs_tests.rs (see the CEP:TEST-DISTRIBUTION header there).
// CEP:SECURITY: Variants leak no backing-store contents beyond the failing index (design.md CIV-REQ-009; threat model TM-1, TM-2).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FsError {
    /// The superblock magic is not the CIVFS magic.
    BadMagic,
    /// The superblock version is not the supported on-disk version.
    BadVersion,
    /// A stored checksum (superblock or inode) does not match its bytes.
    BadChecksum,
    /// A structural field is inconsistent: impossible geometry, forged bitmap
    /// tail or metadata bits, unknown inode mode, nonzero reserved bytes,
    /// wrong root-directory shape, or a directory entry flag outside the
    /// active set.
    GeometryInconsistent,
    /// The caller-provided backing store is shorter than the superblock or
    /// shorter than the geometry requires.
    BackingTooSmall,
    /// An inode index is outside the fixed inode table.
    InodeIndexInvalid,
    /// An inode index addresses a table slot that is free.
    InodeNotFound,
    /// The addressed inode is a directory, so the file operation refuses it.
    NotAFile,
    /// An extent block is outside the data region or the block count, or the
    /// extent is non-canonical (nonzero block with zero length).
    ExtentOutOfRange,
    /// Two extents of one inode cover overlapping block ranges.
    ExtentOverlap,
    /// The fixed extent array has no free slot (or a saturated length) for an
    /// append.
    ExtentFull,
    /// The inode size exceeds the byte capacity of its extent list.
    SizeExceedsCapacity,
    /// A block index or a file block offset is outside its permitted range.
    BlockOutOfRange,
    /// The allocation bitmap has no free block.
    BitmapFull,
    /// Freeing a block that the bitmap already reports as free.
    DoubleFree,
    /// A validated inode claims a block the allocation bitmap reports as
    /// unallocated.
    NotAllocated,
    /// A name is empty, contains an interior zero byte, or exceeds the
    /// sixteen-byte name field.
    NameInvalid,
    /// A name already exists among the active directory entries (or a forged
    /// directory carries two active entries with one name).
    NameDuplicate,
    /// The one-block directory has no free entry slot.
    DirFull,
    /// A directory removal target is not an active entry.
    DirEntryNotFound,
    /// The fixed inode table has no free slot.
    InodeTableFull,
    /// The journal region has no free record for the append.
    JournalFull,
    /// A journal append sequence number is not above the last sequence, or
    /// does not match the open transaction.
    JournalSequenceStale,
    /// A journal record append requires an open BEGIN (or a closed
    /// transaction) and the cursor state disagrees.
    JournalNoCommit,
    /// A structurally inconsistent journal was found during recovery: unknown
    /// record kind, records outside the open transaction, non-monotonic
    /// sequence, a write target outside the writable region, or a non-empty
    /// record with the empty marker kind.
    ReplayMismatch,
    /// A caller buffer length does not match the block size or the record
    /// payload length the operation requires.
    BufferTooSmall,
}

impl fmt::Display for FsError {
    // CEP:ID: CS-d201
    // CEP:WHAT: Renders each FsError variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable filesystem failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and leak no backing bytes.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message below 48 bytes; no allocation, no locks.
    // CEP:EVIDENCE: display classification assertions in tests/fs_tests.rs scenario one and two.
    // CEP:SECURITY: Messages are fixed strings; no backing-store bytes are rendered (threat model TM-1, TM-2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            FsError::BadMagic => "superblock magic mismatch",
            FsError::BadVersion => "superblock version unsupported",
            FsError::BadChecksum => "stored checksum mismatch",
            FsError::GeometryInconsistent => "on-disk structure inconsistent",
            FsError::BackingTooSmall => "backing store too small",
            FsError::InodeIndexInvalid => "inode index outside the table",
            FsError::InodeNotFound => "inode slot is free",
            FsError::NotAFile => "inode is not a file",
            FsError::ExtentOutOfRange => "extent outside the data region",
            FsError::ExtentOverlap => "inode extents overlap",
            FsError::ExtentFull => "extent array exhausted",
            FsError::SizeExceedsCapacity => "size exceeds extent capacity",
            FsError::BlockOutOfRange => "block index or offset out of range",
            FsError::BitmapFull => "no free block in the bitmap",
            FsError::DoubleFree => "block already free",
            FsError::NotAllocated => "inode claims an unallocated block",
            FsError::NameInvalid => "directory name malformed",
            FsError::NameDuplicate => "directory name already active",
            FsError::DirFull => "directory block has no free slot",
            FsError::DirEntryNotFound => "directory entry not active",
            FsError::InodeTableFull => "inode table has no free slot",
            FsError::JournalFull => "journal region exhausted",
            FsError::JournalSequenceStale => "journal sequence not monotonic",
            FsError::JournalNoCommit => "journal transaction marker missing",
            FsError::ReplayMismatch => "journal structure invalid at recovery",
            FsError::BufferTooSmall => "caller buffer length mismatch",
        };
        f.write_str(message)
    }
}

impl core::error::Error for FsError {}
