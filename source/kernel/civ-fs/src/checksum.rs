// CEP:FILE: source/kernel/civ-fs/src/checksum.rs
// CEP:WHAT: The CIVFS corruption-detection checksum: a two-accumulator wrapping (Fletcher-style) checksum over caller-provided bytes, used by the superblock, the inode table, and the journal records.
// CEP:WHY: design.md 6.3 requires checksums over the on-disk structures so random and torn-write corruption is detected before any field is trusted (threat model TM-1); the non-cryptographic limit and the journal commit marker as the integrity boundary for crash consistency are documented here and in lib.rs.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The function is total over every input slice; it never fails and never panics.
// CEP:ASSUMES: The checksum is a corruption detector only: it detects every single-byte change and all torn-write residue with overwhelming probability, but a deliberate adversary can recompute it (documented limit; cryptographic hashing is a separate audited-library integration tracked by design.md 6.4 and ticket CEP-140).
// CEP:COST: O(n) adds over the byte slice, two u32 accumulators, no branches except the loop, no allocation.
// CEP:EVIDENCE: checksum round-trip and flip-detection assertions in tests/fs_tests.rs; the checksum path is pinned by Kani harnesses proof_superblock_validation_fail_closed and proof_journal_replay_crash_consistent.
// CEP:SECURITY: Untrusted on-disk bytes flow through this function on every validation path (threat model TM-1); the function itself only reads.

//! Corruption-detection checksum for the CIVFS on-disk structures.

/// Fold mask for the low sixteen bits of each accumulator.
pub const CHECKSUM_FOLD_MASK: u32 = 0xFFFF;
/// Shift that packs the two folded accumulators into one u32.
pub const CHECKSUM_PACK_SHIFT: u32 = 16;

/// Computes the two-accumulator wrapping (Fletcher-style) checksum of a
/// byte slice and packs the folded accumulators into one u32.
///
/// Total over every slice, including the empty slice (returns the folded
/// zero state). The value detects every single-byte change and random
/// multi-byte corruption with collision probability about two to the
/// minus 32; it is not a forgery-resistant authenticator (documented
/// limit; ticket CEP-140).
///
/// Cost: O(n) single-pass adds with wrapping arithmetic; two u32
/// registers; the loop is the only branch; no allocation.
// CEP:ID: CS-d202
// CEP:WHAT: Computes the two-accumulator wrapping (Fletcher-style) checksum of a byte slice and packs the folded accumulators into one u32.
// CEP:WHY: design.md 6.3 checksums: the superblock, each inode, and each journal record store this value so the validating parser can reject corruption before trusting any field (design.md 6.4 malformed filesystem handling; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; the function is total over all slices, including empty slices (returns the folded zero state).
// CEP:ASSUMES: The value detects any single-byte change (both folded accumulators shift by a nonzero delta below 2 to the sixteenth) and detects random multi-byte corruption with collision probability about 2 to the minus 32; it is not a forgery-resistant MAC (limit documented in the module header and lib.rs; cryptographic integration is ticket CEP-140).
// CEP:COST: O(n) single-pass adds with wrapping arithmetic; two u32 registers; loop is the only branch; no allocation.
// CEP:EVIDENCE: flip-detection and round-trip assertions in tests/fs_tests.rs; every parse path in superblock.rs, inode.rs, and journal.rs compares against this function.
// CEP:SECURITY: Reads untrusted bytes only (threat model TM-1); the checksum is the corruption boundary and the journal COMMIT marker is the integrity boundary for crash consistency.
pub fn checksum_bytes(bytes: &[u8]) -> u32 {
    let mut sum_low: u32 = 0;
    let mut sum_high: u32 = 0;
    for &byte in bytes {
        sum_low = sum_low.wrapping_add(byte as u32);
        sum_high = sum_high.wrapping_add(sum_low);
    }
    (sum_high & CHECKSUM_FOLD_MASK) << CHECKSUM_PACK_SHIFT | (sum_low & CHECKSUM_FOLD_MASK)
}
