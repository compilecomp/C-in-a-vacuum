// CEP:FILE: source/kernel/civ-fs/src/dir.rs
// CEP:WHAT: The CIVFS one-block linear directory format: fixed-size entries (sixteen-byte zero-padded name, inode index, active flag, zeroed reserved bytes), name validation (non-empty, no interior zero, fits the field), full-block parse with duplicate detection, linear lookup, first-free-slot insert with uniqueness check, and deactivating removal that frees the slot for reuse.
// CEP:WHY: design.md 6.3 directory format requires a validated, bounded namespace map whose insert, lookup, and removal semantics are exact; design.md 6.4 malformed-filesystem handling and threat model TM-1 make every entry byte untrusted, and TM-2 makes every query name untrusted.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse_block returns BufferTooSmall for a short block, GeometryInconsistent for entry flags outside the active set or nonzero reserved bytes, NameInvalid for an active entry with a malformed name, NameDuplicate for two active entries sharing one name, and InodeIndexInvalid for an active entry pointing outside the inode table; insert returns NameInvalid, NameDuplicate, or DirFull; remove returns DirEntryNotFound or the removal target errors; never panics.
// CEP:ASSUMES: One directory occupies exactly one block (the name-bound of the model; multi-block directories are ticket CEP-139), so the entry capacity is block_size div DIR_ENTRY_SIZE; entries are unsorted and scanned linearly; insertion takes the first inactive or unused slot; removal only clears the active flag, leaving stale name bytes that no scan trusts; directory size counts active entries.
// CEP:COST: parse_block is O(entries) with a pairwise duplicate scan (quadratic in the small bounded entry count); lookup, insert, and remove are O(entries) linear scans with constant per-entry name compares.
// CEP:EVIDENCE: adversarial directory matrix in tests/fs_tests.rs; Kani harness proof_dir_lookup_insert_exact pins insert iff-conditions, exact lookup, and removal slot reuse.
// CEP:SECURITY: Entry bytes and query names are untrusted (threat model TM-1, TM-2); every field is validated before use and inactive entries are never trusted.

//! One-block linear directory format of CIVFS.

use crate::codec::{read_u32_le, write_u32_le};
use crate::error::FsError;
use crate::superblock::Geometry;

/// Bytes of one directory-entry record.
pub const DIR_ENTRY_SIZE: usize = 24;
/// Bytes of the fixed name field.
pub const DIR_NAME_LEN: usize = 16;
/// Byte offset of the inode field.
pub const DIR_ENTRY_INODE_OFF: usize = 16;
/// Byte offset of the flags field.
pub const DIR_ENTRY_FLAGS_OFF: usize = 20;
/// First byte of the reserved tail (must be zero).
pub const DIR_ENTRY_RESERVED_OFF: usize = 21;
/// Flag value of an active entry.
pub const DIR_FLAG_ACTIVE: u8 = 1;
/// Flag value of an inactive (removed or unused) entry.
pub const DIR_FLAG_INACTIVE: u8 = 0;

/// Number of directory entries that fit in one block of the geometry.
// CEP:WHAT: Computes the one-block directory entry capacity from the block size.
// CEP:WHY: design.md 6.3 directory format with the one-block bound (ticket CEP-139 for multi-block directories): every insert bound and size validation uses this exact capacity.
// CEP:STATUS: complete
// CEP:FAILURE: none; the block size is a validated power of two at least 64, so the capacity is at least two entries.
// CEP:ASSUMES: geometry came from the superblock validation.
// CEP:COST: O(1) divide.
// CEP:EVIDENCE: insert bounds in tests/fs_tests.rs and the Kani harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: derived from a validated field.
pub fn entries_per_block(block_size: u16) -> usize {
    block_size as usize / DIR_ENTRY_SIZE
}

/// Validates a name slice and pads it into the fixed name field.
///
/// A valid name is one to sixteen bytes with no zero byte. Empty names,
/// names longer than the field, and names with an interior zero fail
/// closed with [`NameInvalid`](FsError::NameInvalid); success returns the
/// zero-padded sixteen-byte field.
///
/// Cost: O(name length) copy.
// CEP:ID: CS-d214
// CEP:WHAT: Validates a name slice (one to sixteen bytes, no zero byte) and pads it into the fixed sixteen-byte field.
// CEP:WHY: design.md 6.3 directory format names are fixed small fields; the no-interior-zero rule makes the zero padding unambiguous and the empty name invalid (threat model TM-1, TM-2 malformed names fail closed).
// CEP:STATUS: complete
// CEP:FAILURE: NameInvalid for an empty name, a name longer than the field, or any zero byte inside the name; never panics.
// CEP:ASSUMES: The caller passes the raw unpadded name bytes.
// CEP:COST: O(name length) copy.
// CEP:EVIDENCE: malformed-name scenarios in tests/fs_tests.rs.
// CEP:SECURITY: Untrusted name bytes; validation precedes every insert and lookup.
pub fn pad_name(name: &[u8]) -> Result<[u8; DIR_NAME_LEN], FsError> {
    if name.is_empty() || name.len() > DIR_NAME_LEN {
        return Err(FsError::NameInvalid);
    }
    let mut field = [0; DIR_NAME_LEN];
    for (index, &byte) in name.iter().enumerate() {
        if byte == 0 {
            return Err(FsError::NameInvalid);
        }
        field[index] = byte;
    }
    Ok(field)
}

// CEP:WHAT: Validates one stored name field (non-empty, zeros only as the pad suffix).
// CEP:WHY: A forged entry could craft a name with an interior zero to alias a different query; the suffix rule makes the stored form canonical (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: NameInvalid for an all-zero field or a zero byte followed by a nonzero byte; never panics.
// CEP:ASSUMES: The field is the fixed sixteen bytes.
// CEP:COST: O(field length) single pass.
// CEP:EVIDENCE: forged-entry scenarios in tests/fs_tests.rs.
// CEP:SECURITY: Untrusted stored bytes.
fn validate_stored_name(field: &[u8; DIR_NAME_LEN]) -> Result<(), FsError> {
    if field[0] == 0 {
        return Err(FsError::NameInvalid);
    }
    let mut seen_pad = false;
    for &byte in field {
        if byte == 0 {
            seen_pad = true;
        } else if seen_pad {
            return Err(FsError::NameInvalid);
        }
    }
    Ok(())
}

/// Parses and validates one one-block directory.
///
/// Rejects entry flags outside the active set, nonzero reserved bytes,
/// malformed active names, active inode indices outside the table, and
/// two active entries sharing one name; a short block fails with
/// [`BufferTooSmall`](FsError::BufferTooSmall). Acceptance holds exactly
/// when the whole block is well-formed.
///
/// Cost: O(entries) validation plus the pairwise duplicate scan over the
/// bounded capacity.
// CEP:ID: CS-d215
// CEP:WHAT: Parses and validates one one-block directory: entry flags, reserved bytes, active names, active inode indices, and pairwise name uniqueness.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: a forged directory block must fail closed at mount before any lookup trusts an entry (threat model TM-1); duplicate active names would make lookup ambiguous, so they are rejected.
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall for a block shorter than the entry span; GeometryInconsistent for flags outside the active set or nonzero reserved bytes; NameInvalid for a malformed active name; NameDuplicate for two active entries with one name; InodeIndexInvalid for an active inode index outside the table; never panics.
// CEP:ASSUMES: One-block directories per the model bound; inactive entries keep stale bytes that are not validated (documented: no scan trusts them).
// CEP:COST: O(entries) validation plus the pairwise duplicate scan over the bounded capacity.
// CEP:EVIDENCE: forged-directory matrix in tests/fs_tests.rs.
// CEP:SECURITY: Untrusted device bytes; total validation before use.
pub fn parse_block(block: &[u8], geometry: &Geometry) -> Result<(), FsError> {
    let capacity = entries_per_block(geometry.block_size);
    let span = capacity * DIR_ENTRY_SIZE;
    if block.len() < span {
        return Err(FsError::BufferTooSmall);
    }
    for slot in 0..capacity {
        let base = slot * DIR_ENTRY_SIZE;
        let flags = block[base + DIR_ENTRY_FLAGS_OFF];
        if flags != DIR_FLAG_ACTIVE && flags != DIR_FLAG_INACTIVE {
            return Err(FsError::GeometryInconsistent);
        }
        for reserved in DIR_ENTRY_RESERVED_OFF..DIR_ENTRY_SIZE {
            if block[base + reserved] != 0 {
                return Err(FsError::GeometryInconsistent);
            }
        }
        if flags != DIR_FLAG_ACTIVE {
            continue;
        }
        let name: [u8; DIR_NAME_LEN] = block
            .get(base..base + DIR_NAME_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(FsError::BufferTooSmall)?;
        validate_stored_name(&name)?;
        let inode =
            read_u32_le(block, base + DIR_ENTRY_INODE_OFF).ok_or(FsError::BufferTooSmall)?;
        if inode >= geometry.inode_count {
            return Err(FsError::InodeIndexInvalid);
        }
        for prior in 0..slot {
            if entry_is_active(block, prior) && slot_name_eq(block, prior, &name) {
                return Err(FsError::NameDuplicate);
            }
        }
    }
    Ok(())
}

/// Looks up one name among the active entries (linear scan).
///
/// Returns the inode of the unique matching active entry, or `None`.
/// The block must have passed [`parse_block`]; the lookup still skips
/// inactive entries defensively.
// CEP:ID: CS-d216
// CEP:WHAT: Scans the directory block linearly for the unique active entry matching the validated query name.
// CEP:WHY: design.md 6.3 directory format lookup semantics: after parse_block the active set is duplicate-free, so lookup is exact; TM-2 query names are validated first.
// CEP:STATUS: complete
// CEP:FAILURE: NameInvalid for a malformed query name; BufferTooSmall for a short block; never panics.
// CEP:ASSUMES: parse_block validated the block (mount or module caller); lookup still ignores inactive entries.
// CEP:COST: O(entries) with constant name compares.
// CEP:EVIDENCE: lookup exactness in tests/fs_tests.rs; Kani harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: Untrusted query names and untrusted block bytes (threat model TM-1, TM-2).
pub fn lookup(block: &[u8], geometry: &Geometry, name: &[u8]) -> Result<Option<u32>, FsError> {
    let query = pad_name(name)?;
    let capacity = entries_per_block(geometry.block_size);
    let span = capacity * DIR_ENTRY_SIZE;
    if block.len() < span {
        return Err(FsError::BufferTooSmall);
    }
    for slot in 0..capacity {
        if !entry_is_active(block, slot) {
            continue;
        }
        if slot_name_eq(block, slot, &query) {
            let inode = read_u32_le(block, slot * DIR_ENTRY_SIZE + DIR_ENTRY_INODE_OFF)
                .ok_or(FsError::BufferTooSmall)?;
            return Ok(Some(inode));
        }
    }
    Ok(None)
}

/// Inserts one validated name into the first free slot.
///
/// The insert succeeds exactly when the name is valid, no active entry
/// already holds it, the inode index is inside the table, and a slot is
/// free; every rejection (malformed name, duplicate, out-of-range inode,
/// short block, full directory) mutates nothing.
///
/// Cost: O(entries) duplicate scan and slot search in one pass.
// CEP:ID: CS-d217
// CEP:WHAT: Inserts a validated name into the first inactive or unused slot after checking active-entry uniqueness.
// CEP:WHY: design.md 6.3 directory format insert semantics: appends in scan order, rejects duplicates (NameDuplicate), and fills the block (DirFull) exactly when every slot is active; the insert writes the canonical entry (name, inode, active flag, zero reserved).
// CEP:STATUS: complete
// CEP:FAILURE: NameInvalid for a malformed name; BufferTooSmall for a short block; NameDuplicate when an active entry already holds the name (no mutation); DirFull when no slot is free (no mutation); InodeIndexInvalid when the inode is outside the table; never panics.
// CEP:ASSUMES: parse_block validated the block; insertion appends into the first free slot (first-fit reuse of removed slots).
// CEP:COST: O(entries) duplicate scan and slot search in one pass.
// CEP:EVIDENCE: insert iff-conditions in tests/fs_tests.rs; Kani harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: Untrusted names and block bytes; rejection is transactional (no mutation on error).
pub fn insert(
    block: &mut [u8],
    geometry: &Geometry,
    name: &[u8],
    inode: u32,
) -> Result<(), FsError> {
    let field = pad_name(name)?;
    if inode >= geometry.inode_count {
        return Err(FsError::InodeIndexInvalid);
    }
    let capacity = entries_per_block(geometry.block_size);
    let span = capacity * DIR_ENTRY_SIZE;
    if block.len() < span {
        return Err(FsError::BufferTooSmall);
    }
    let mut free_slot: Option<usize> = None;
    for slot in 0..capacity {
        if entry_is_active(block, slot) {
            if slot_name_eq(block, slot, &field) {
                return Err(FsError::NameDuplicate);
            }
        } else if free_slot.is_none() {
            free_slot = Some(slot);
        }
    }
    let slot = match free_slot {
        Some(found) => found,
        None => return Err(FsError::DirFull),
    };
    let base = slot * DIR_ENTRY_SIZE;
    for (offset, &byte) in field.iter().enumerate() {
        block[base + offset] = byte;
    }
    write_u32_le(block, base + DIR_ENTRY_INODE_OFF, inode).ok_or(FsError::BufferTooSmall)?;
    block[base + DIR_ENTRY_FLAGS_OFF] = DIR_FLAG_ACTIVE;
    for reserved in DIR_ENTRY_RESERVED_OFF..DIR_ENTRY_SIZE {
        block[base + reserved] = 0;
    }
    Ok(())
}

/// Deactivates the active entry of one name (removal).
///
/// Returns the inode the entry held. The stale name and inode bytes stay
/// behind in the inactive slot; no scan trusts them, and a later insert
/// overwrites the slot.
// CEP:ID: CS-d218
// CEP:WHAT: Finds the active entry of a validated name and clears its active flag, freeing the slot for reuse.
// CEP:WHY: design.md 6.3 directory format removal semantics: deactivation keeps the format stable and makes slot reuse deterministic; TM-2 names are validated first.
// CEP:STATUS: complete
// CEP:FAILURE: NameInvalid for a malformed name; BufferTooSmall for a short block; DirEntryNotFound when no active entry holds the name (no mutation); never panics.
// CEP:ASSUMES: parse_block validated the block.
// CEP:COST: O(entries) linear scan.
// CEP:EVIDENCE: removal and reuse scenarios in tests/fs_tests.rs; Kani harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: Untrusted names and block bytes; rejection is transactional.
pub fn remove(block: &mut [u8], geometry: &Geometry, name: &[u8]) -> Result<u32, FsError> {
    let query = pad_name(name)?;
    let capacity = entries_per_block(geometry.block_size);
    let span = capacity * DIR_ENTRY_SIZE;
    if block.len() < span {
        return Err(FsError::BufferTooSmall);
    }
    for slot in 0..capacity {
        if !entry_is_active(block, slot) {
            continue;
        }
        if slot_name_eq(block, slot, &query) {
            let inode = read_u32_le(block, slot * DIR_ENTRY_SIZE + DIR_ENTRY_INODE_OFF)
                .ok_or(FsError::BufferTooSmall)?;
            block[slot * DIR_ENTRY_SIZE + DIR_ENTRY_FLAGS_OFF] = DIR_FLAG_INACTIVE;
            return Ok(inode);
        }
    }
    Err(FsError::DirEntryNotFound)
}

// CEP:WHAT: Reports whether one entry slot is active.
// CEP:WHY: Every scan needs the active test as one named probe; inactive slots are never trusted.
// CEP:STATUS: complete
// CEP:FAILURE: none for slot-aligned indices below the capacity (caller-checked).
// CEP:ASSUMES: slot is below the capacity and the block covers the span.
// CEP:COST: O(1).
// CEP:EVIDENCE: exercised by every directory operation.
// CEP:SECURITY: Reads the untrusted flag byte but never trusts inactive content.
fn entry_is_active(block: &[u8], slot: usize) -> bool {
    block[slot * DIR_ENTRY_SIZE + DIR_ENTRY_FLAGS_OFF] == DIR_FLAG_ACTIVE
}

// CEP:WHAT: Compares one entry slot name field against a padded query.
// CEP:WHY: Lookup, insert-uniqueness, and removal all share the exact sixteen-byte field compare.
// CEP:STATUS: complete
// CEP:FAILURE: none for slot-aligned indices below the capacity (caller-checked).
// CEP:ASSUMES: slot is below the capacity and the block covers the span.
// CEP:COST: O(field length).
// CEP:EVIDENCE: exercised by every directory operation.
// CEP:SECURITY: Reads untrusted stored bytes.
fn slot_name_eq(block: &[u8], slot: usize, field: &[u8; DIR_NAME_LEN]) -> bool {
    let base = slot * DIR_ENTRY_SIZE;
    for offset in 0..DIR_NAME_LEN {
        if block[base + offset] != field[offset] {
            return false;
        }
    }
    true
}
