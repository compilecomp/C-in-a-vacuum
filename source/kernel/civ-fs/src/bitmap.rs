// CEP:FILE: source/kernel/civ-fs/src/bitmap.rs
// CEP:WHAT: The CIVFS block-allocation bitmap over caller-provided bytes: mount validation against forged bit patterns (tail bits clear, metadata bits set), cyclic-cursor first-fit allocation with a caller-specified hint, typed free with double-free rejection, bit test, and exact free-count accounting.
// CEP:WHY: design.md 6.3 allocation bitmap and free-space management require a validated allocator whose accounting is exact; design.md 6.4 malformed-filesystem handling and threat model TM-1 make the bitmap bytes untrusted, and TM-2 makes every block index untrusted at the API.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: validate returns GeometryInconsistent for set tail bits beyond bit_count or clear metadata bits below metadata_end; free and test return BlockOutOfRange for bits at or above bit_count; free returns DoubleFree for an already-clear bit with no mutation; alloc returns None only when no bit is clear; never panics.
// CEP:ASSUMES: One bitmap byte holds eight bits, bit i lives in byte i div 8 at bit i mod 8, set means allocated; the bitmap covers every block including metadata blocks, whose bits are held set by format and mount validation; free-count is the number of clear bits in [0, bit_count) and is maintained exactly by alloc and free.
// CEP:COST: validate is O(bytes) popcount; alloc is O(bit_count) worst case (cyclic scan) and O(1) amortized near the cursor; free and test are O(1).
// CEP:EVIDENCE: adversarial bitmap matrix in tests/fs_tests.rs; Kani harness proof_bitmap_alloc_free_inverse pins distinct allocation, the typed double-free rejection with no mutation, and exact free-count conservation over a bounded symbolic run.
// CEP:SECURITY: The bitmap bytes and every index are untrusted (threat model TM-1, TM-2); all operations are total and fail closed.

//! Block-allocation bitmap of CIVFS.

use crate::error::FsError;

/// Bits tracked per bitmap byte.
pub const BITMAP_BITS_PER_BYTE: usize = 8;
/// Shift that maps a bit index to its byte index.
pub const BITMAP_BYTE_SHIFT: usize = 3;
/// Mask that maps a bit index to its bit position inside the byte.
pub const BITMAP_BIT_MASK: usize = 7;

/// Allocator state carried between operations by the filesystem facade.
///
/// `cursor` is the cyclic first-fit scan position (the block after the last
/// allocation, or the most recently freed block); `free_count` is the exact
/// number of clear bits in `[0, bit_count)` and is conserved: alloc
/// decrements it exactly when it returns a block, free increments it
/// exactly when it succeeds, and every typed rejection leaves both the
/// bytes and the count untouched.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BitmapState {
    /// Next cyclic scan start for allocation.
    pub cursor: u32,
    /// Exact count of free (clear) bits in the tracked range.
    pub free_count: u32,
}

/// Validates untrusted bitmap bytes against forged patterns and counts
/// the exact free-block count.
///
/// Every bit below `metadata_end` (the metadata blocks) must be set, every
/// bit at or above `bit_count` (the tail beyond the tracked range) must be
/// clear, and the words slice must cover the tracked range. Acceptance
/// holds exactly when all three conditions hold; the returned count is the
/// number of clear bits in `[metadata_end, bit_count)`.
///
/// Cost: O(words length) single pass with a popcount.
// CEP:ID: CS-d206
// CEP:WHAT: Validates untrusted bitmap bytes against forged patterns (tail bits beyond the tracked range must be clear, metadata bits below metadata_end must be set) and returns the exact free-block count.
// CEP:WHY: design.md 6.3 allocation bitmap and 6.4 malformed-filesystem handling: a forged bitmap could hand metadata blocks to files or under-count free space; mount must fail closed before any allocation trusts the bytes (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: GeometryInconsistent for a set bit at or above bit_count, a clear bit below metadata_end, or a metadata_end above bit_count; BufferTooSmall when the words slice is shorter than the bytes the tracked range needs; never panics.
// CEP:ASSUMES: Bit i lives in byte i div 8; the words slice is the single bitmap block; metadata_end equals the first data block of the validated geometry.
// CEP:COST: O(words length) single pass with a popcount; no allocation.
// CEP:EVIDENCE: forged-bitmap scenarios in tests/fs_tests.rs; free-count agreement with allocation runs in the same file.
// CEP:SECURITY: Bitmap bytes are untrusted device input (threat model TM-1); every bit is checked before the count is returned.
pub fn validate(words: &[u8], bit_count: u32, metadata_end: u32) -> Result<u32, FsError> {
    let needed_bytes = (bit_count as usize).div_ceil(BITMAP_BITS_PER_BYTE);
    if words.len() < needed_bytes {
        return Err(FsError::BufferTooSmall);
    }
    if metadata_end > bit_count {
        return Err(FsError::GeometryInconsistent);
    }
    let mut free_count: u32 = 0;
    for bit in 0..bit_count as usize {
        let is_set = test_bit(words, bit);
        if bit < metadata_end as usize {
            if !is_set {
                return Err(FsError::GeometryInconsistent);
            }
        } else if !is_set {
            free_count += 1;
        }
    }
    for tail in bit_count as usize..words.len() * BITMAP_BITS_PER_BYTE {
        if test_bit(words, tail) {
            return Err(FsError::GeometryInconsistent);
        }
    }
    Ok(free_count)
}

// CEP:WHAT: Reads one bit by absolute index without bounds validation.
// CEP:WHY: The shared bit probe of the module; callers pre-validate the index range so the probe itself stays O(1) and branch-free.
// CEP:STATUS: complete
// CEP:FAILURE: none for a bit index below words length times eight (guaranteed by every caller's bounds check).
// CEP:ASSUMES: The caller validated bit < words.len() * 8; the shift-and-mask encoding documented in the module header.
// CEP:COST: O(1) shift and mask.
// CEP:EVIDENCE: exercised by every bitmap operation and the Kani harness proof_bitmap_alloc_free_inverse.
// CEP:SECURITY: Reads untrusted bytes (threat model TM-1) but only after the caller's range check.
fn test_bit(words: &[u8], bit: usize) -> bool {
    let byte = words[bit >> BITMAP_BYTE_SHIFT];
    (byte >> (bit & BITMAP_BIT_MASK)) & 1 == 1
}

/// Reads one allocation bit with a typed bounds check.
///
/// Returns `true` when the block is allocated. Bits at or above
/// `bit_count` fail closed with [`BlockOutOfRange`](FsError::BlockOutOfRange).
// CEP:ID: CS-d207
// CEP:WHAT: Tests one allocation bit with bounds validation and a typed rejection.
// CEP:WHY: The inode cross-check at mount and the facade's free path need a total bit probe over untrusted indices (threat model TM-2: a malicious caller passes arbitrary block indices).
// CEP:STATUS: complete
// CEP:FAILURE: BlockOutOfRange for a bit at or above bit_count; never panics.
// CEP:ASSUMES: The words slice covers the tracked range (validated at mount).
// CEP:COST: O(1).
// CEP:EVIDENCE: mount cross-check and out-of-range scenarios in tests/fs_tests.rs.
// CEP:SECURITY: Untrusted index, total behavior, fail closed.
pub fn test(words: &[u8], bit_count: u32, bit: u32) -> Result<bool, FsError> {
    if bit >= bit_count {
        return Err(FsError::BlockOutOfRange);
    }
    Ok(test_bit(words, bit as usize))
}

/// Allocates the first clear bit in a cyclic first-fit scan.
///
/// The scan starts at `hint mod bit_count` (the caller-specified hint is
/// honored; the facade passes the stored cursor), wraps once, sets the
/// found bit, advances the cursor past it, decrements the exact free
/// count, and returns the block index. Returns `None` only when every
/// tracked bit is set (the facade reports [`BitmapFull`](FsError::BitmapFull)).
// CEP:ID: CS-d208
// CEP:WHAT: Runs the cyclic-cursor first-fit allocation over the bitmap bytes, setting the first clear bit from the honored hint.
// CEP:WHY: design.md 6.3 free-space management: first-fit with a cyclic cursor gives distinct blocks, bounded scan cost, and a deterministic allocation order the proofs can pin (no double allocation).
// CEP:STATUS: complete
// CEP:FAILURE: None when no clear bit exists in the tracked range (no mutation in that case); never panics; the hint wraps modulo bit_count.
// CEP:ASSUMES: The words slice covers the tracked range and metadata bits are set (validated at mount), so the scan never returns a metadata block; free_count equals the clear-bit count before the call.
// CEP:COST: O(bit_count) worst case for a full revolution, O(1) when the hint region is free; one mutation and one decrement on success.
// CEP:EVIDENCE: allocation invariants in tests/fs_tests.rs; Kani harness proof_bitmap_alloc_free_inverse (distinctness, conservation, cursor honored).
// CEP:SECURITY: The hint and the bytes are untrusted (threat model TM-1, TM-2); the scan is total over every hint value.
pub fn alloc(words: &mut [u8], bit_count: u32, state: &mut BitmapState, hint: u32) -> Option<u32> {
    if bit_count == 0 {
        return None;
    }
    let span = bit_count as usize;
    let start = (hint as usize % span) as u32;
    for step in 0..bit_count {
        let candidate = (start + step) % bit_count;
        let index = candidate as usize;
        if !test_bit(words, index) {
            let byte = &mut words[index >> BITMAP_BYTE_SHIFT];
            *byte |= 1 << (index & BITMAP_BIT_MASK);
            state.cursor = (candidate + 1) % bit_count;
            state.free_count -= 1;
            return Some(candidate);
        }
    }
    None
}

/// Sets one allocation bit with a typed bounds check (format path).
///
/// Unlike alloc and free this operates on a fresh (zeroed) bitmap where
/// the caller knows the bit is clear; setting a metadata bit during
/// format is the only intended use.
// CEP:WHAT: Sets one allocation bit after a bounds check.
// CEP:WHY: The format path marks the metadata blocks and the root-directory block allocated without going through the allocator state.
// CEP:STATUS: complete
// CEP:FAILURE: BlockOutOfRange for a bit at or above bit_count; never panics.
// CEP:ASSUMES: The words slice covers the tracked range; the bit is clear (fresh format).
// CEP:COST: O(1).
// CEP:EVIDENCE: format-then-mount round-trip in tests/fs_tests.rs.
// CEP:SECURITY: Writes only caller-chosen indices after the bounds check.
pub fn set(words: &mut [u8], bit_count: u32, bit: u32) -> Result<(), FsError> {
    if bit >= bit_count {
        return Err(FsError::BlockOutOfRange);
    }
    let index = bit as usize;
    words[index >> BITMAP_BYTE_SHIFT] |= 1 << (index & BITMAP_BIT_MASK);
    Ok(())
}

/// Frees one allocation bit with typed double-free rejection.
///
/// On success the bit is cleared, the cursor moves to the freed block
/// (first-fit reuse), and the exact free count increments. A bit at or
/// above `bit_count` fails with [`BlockOutOfRange`](FsError::BlockOutOfRange);
/// an already-clear bit fails with [`DoubleFree`](FsError::DoubleFree) and
/// mutates nothing: neither the bytes nor the count.
// CEP:ID: CS-d209
// CEP:WHAT: Clears one allocation bit with exact accounting and a no-mutation typed rejection for double frees and out-of-range bits.
// CEP:WHY: design.md 6.3 free-space management and design.md 6.4 malformed-filesystem handling: freeing free space is the classic metadata corruption the model must reject (threat model TM-2, and the mount cross-check covers the on-disk equivalent).
// CEP:STATUS: complete
// CEP:FAILURE: BlockOutOfRange for a bit at or above bit_count; DoubleFree for a clear bit, with byte-identical words and an unchanged free count; never panics.
// CEP:ASSUMES: The words slice covers the tracked range; free_count equals the clear-bit count before the call.
// CEP:COST: O(1).
// CEP:EVIDENCE: double-free and out-of-range scenarios in tests/fs_tests.rs; Kani harness proof_bitmap_alloc_free_inverse (no-mutation rejection, conservation).
// CEP:SECURITY: Untrusted bit index (threat model TM-2); total, fail closed, transactional on rejection.
pub fn free(
    words: &mut [u8],
    bit_count: u32,
    state: &mut BitmapState,
    bit: u32,
) -> Result<(), FsError> {
    if bit >= bit_count {
        return Err(FsError::BlockOutOfRange);
    }
    let index = bit as usize;
    if !test_bit(words, index) {
        return Err(FsError::DoubleFree);
    }
    let byte = &mut words[index >> BITMAP_BYTE_SHIFT];
    *byte &= !(1 << (index & BITMAP_BIT_MASK));
    state.cursor = bit;
    state.free_count += 1;
    Ok(())
}
