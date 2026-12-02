// CEP:FILE: source/kernel/civ-net/src/checksum.rs
// CEP:WHAT: The sixteen-bit internet checksum kernel: the one's-complement fold of big-endian byte pairs over arbitrary slices, the sender-side complement (compute), the receiver-side pair verification (verify), and the end-around-carry word sum (ones_sum) that composes checksums over split buffers.
// CEP:WHY: design.md 7.2 makes the IPv4 header checksum and the ICMP and UDP message checksums protocol-stack obligations and design.md 7.3 layers anti-spoofing validation on top of them; one total, panic-free, allocation-free arithmetic kernel is what lets every codec gate integrity through a single audited implementation instead of per-protocol drift (CIV-REQ-001; threat model TM-1: every checksummed byte is untrusted input).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none of the functions has a failure path: each is total over every slice including the empty slice and slices of odd length; the codec modules decide what to do with the values (typed ChecksumMismatch at their gates).
// CEP:ASSUMES: The one's-complement domain: words are big-endian u16 pairs of consecutive bytes; an odd trailing byte contributes a high-order-only word (zero padding of the missing low byte, per the classic internet checksum); the running sum carries end-around (modulus 65535, with 0xFFFF the all-ones passing value and the empty slice folding to zero); no slice length is bounded.
// CEP:COST: O(length) per call, one load, one shift-or, and one end-around fold step per byte pair; constant memory; no allocation.
// CEP:EVIDENCE: known-answer and corruption assertions in test_checksum_fold_matches_reference_vectors (tests/net_tests.rs); Kani harness proof_checksum_fold_exact (NET-b01) proves the folded sum equals an independently accumulated reference, the verify identity, and that a single flipped bit breaks verification over bounded symbolic slices.
// CEP:SECURITY: The checksum is an integrity mechanism, not an authenticity mechanism: a hostile author can craft bytes that fold to all-ones, which is why the structural validation gates in the codec modules exist on top of it (design.md 7.3; threat model TM-1); the functions are pure and disclose nothing beyond their arguments (CIV-REQ-009).
//! The sixteen-bit internet checksum kernel.
//!
//! Words are big-endian pairs of consecutive bytes. The one's-complement
//! sum adds words with end-around carry (arithmetic modulo 65535, where
//! 0xFFFF is the all-ones passing value). An odd-length slice is summed
//! as if a single zero byte were appended (the trailing byte becomes
//! the high byte of a final word). The classic identities the codecs
//! rely on: `compute(data)` is the value a sender stores for
//! checksum-free data; a message whose stored checksum (in big-endian
//! word form) is correct folds to all-ones, so `compute` of the whole
//! message is zero; and `verify(data, stored)` holds exactly when
//! `compute` over the data followed by the stored word is zero.

/// The all-ones word: the value a correct carried checksum folds to.
pub const ONES_WORD: u16 = 0xFFFF;

/// The all-ones word in the u32 accumulation domain.
const ONES_WORD_U32: u32 = 0xFFFF;

/// The low half of the u32 accumulation domain.
const WORD_MASK: u32 = 0xFFFF;

/// The shift from the low half to the high half of a u32 word.
const WORD_SHIFT: u32 = 16;

/// Bytes per checksum word.
const PAIR_BYTES: usize = 2;

/// The shift placing the first byte of a pair into the high position.
const HIGH_BYTE_SHIFT: u32 = 8;

/// Computes the one's-complement sum of `data`: big-endian u16 pairs
/// folded with end-around carry, an odd trailing byte zero-padded.
///
/// Total over every slice, including the empty slice (sum zero). The
/// returned value is the canonical representative of the slice's sum
/// modulo 65535: a nonzero residue `r` yields `r`, and a zero residue
/// yields `ONES_WORD` when any byte is nonzero (the classic two-zeros
/// property of one's-complement arithmetic) or zero when every byte is
/// zero.
// CEP:ID: NET-a01
// CEP:WHAT: Folds a byte slice into its one's-complement sum of big-endian word pairs with in-loop end-around carry and odd-tail zero padding.
// CEP:WHY: Every checksum gate in the crate (IPv4 header, ICMP message, UDP pseudo-header) reduces to this one kernel; implementing the end-around carry inside the accumulation keeps the value bounded at every step so no slice length can overflow the u32 accumulator, which is the panic-freedom and totality argument (CIV-REQ-001, CIV-REQ-002; design.md 7.2).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all slices, and every arithmetic step is a wrapping add followed by a bounded carry fold, so no input can panic or saturate.
// CEP:ASSUMES: Big-endian word order with zero padding of an odd trailing byte; the one's-complement modulus is 65535 with ONES_WORD as the zero-residue representative for nonzero data.
// CEP:COST: O(length): one load, one word formation, one wrapping add, and one carry-fold step per pair; constant memory, no allocation.
// CEP:EVIDENCE: known-answer vectors (RFC 1071 example, odd length, empty slice) in test_checksum_fold_matches_reference_vectors; equivalence with an independently written post-hoc-fold reference proven by harness NET-b01.
// CEP:SECURITY: Pure function of untrusted bytes; no state, no disclosure (CIV-REQ-009); integrity only, not authenticity (design.md 7.3).
pub fn fold(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    let pair_count = data.len() / PAIR_BYTES;
    for pair_index in 0..pair_count {
        let base = pair_index * PAIR_BYTES;
        let word = ((data[base] as u16) << HIGH_BYTE_SHIFT) | (data[base + 1] as u16);
        total = total.wrapping_add(word as u32);
        total = (total & WORD_MASK) + (total >> WORD_SHIFT);
    }
    if !data.len().is_multiple_of(PAIR_BYTES) {
        let word = (data[data.len() - 1] as u16) << HIGH_BYTE_SHIFT;
        total = total.wrapping_add(word as u32);
        total = (total & WORD_MASK) + (total >> WORD_SHIFT);
    }
    while total > ONES_WORD_U32 {
        total = (total & WORD_MASK) + (total >> WORD_SHIFT);
    }
    total as u16
}

/// The one's-complement sum of two checksum words (end-around carry).
///
/// This is the associative glue for checksums over split buffers: the
/// fold of a concatenation equals the ones-sum of the folds of the
/// parts, which is how the UDP pseudo-header check composes the
/// virtual header with the datagram without copying either.
// CEP:WHAT: Adds two one's-complement words with end-around carry.
// CEP:WHY: The UDP pseudo-header checksum covers a virtual prefix plus the datagram; composing the two folds without allocating a concatenated buffer requires exactly this word-level operation (design.md 7.2 UDP; CIV-REQ-006, CIV-REQ-007).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all word pairs, bounded loop.
// CEP:ASSUMES: Both operands are one's-complement values; the result is the canonical representative of their modulo-65535 sum.
// CEP:COST: O(1): one add and at most two carry-fold steps.
// CEP:EVIDENCE: pseudo-header verification assertions in test_udp_containment_and_pseudo_checksum; used by harness NET-b05 indirectly through the UDP and ICMP paths.
pub fn ones_sum(left: u16, right: u16) -> u16 {
    let mut total = (left as u32) + (right as u32);
    while total > ONES_WORD_U32 {
        total = (total & WORD_MASK) + (total >> WORD_SHIFT);
    }
    total as u16
}

/// Computes the checksum value a sender stores for `data`: the
/// one's-complement complement of the folded sum.
///
/// For checksum-free data (the checksum field zeroed or absent), this
/// is the value to embed in big-endian word form. When `data` is a
/// whole message that already carries its correct embedded checksum,
/// the result is zero (the classic receiver-side restatement, modulo
/// the two-zeros corner where an all-ones fold of all-zero bytes
/// complements to 0xFFFF).
// CEP:WHAT: Returns the one's-complement complement of the folded sum.
// CEP:WHY: Every outbound construction path (IPv4 emit, ICMP emit, UDP compose) must compute the exact stored value through the same kernel the inbound gates verify with, so the two directions cannot drift (design.md 7.2; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all slices.
// CEP:ASSUMES: The caller passes the covered bytes with the checksum field zeroed (sender direction) or embedded (receiver restatement).
// CEP:COST: Identical to fold.
// CEP:EVIDENCE: emit/parse round trips across the codec tests; the verify identity is pinned by harness NET-b01.
#[inline]
pub fn compute(data: &[u8]) -> u16 {
    let folded = fold(data);
    !folded
}

/// Verifies a separately supplied checksum word against `data`.
///
/// Holds exactly when the one's-complement sum of `data`'s words and
/// the stored word is all-ones, which is the same condition as
/// `compute` over `data` followed by the stored word in big-endian
/// form being zero: the pair form and the whole-message
/// "checksum(data) == 0" form of the classic algorithm agree. It also
/// holds for every `stored` produced by `compute` over the same bytes.
// CEP:WHAT: Checks a stored checksum word against the fold of checksum-free data through the all-ones identity.
// CEP:WHY: The task's verify contract (verify(data, checksum) equals checksum(data) == 0) needs one predicate the harness can pin as an exact equivalence rather than an implementation detail (design.md 7.2; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; returns false for every mismatched pair, never panics.
// CEP:ASSUMES: data carries no embedded checksum (its checksum field is zeroed or absent) and stored is the candidate word.
// CEP:COST: O(length) plus one ones_sum.
// CEP:EVIDENCE: harness NET-b01 proves verify(data, compute(data)) holds and a single flipped bit breaks it; corruption scenarios in the codec tests.
#[inline]
pub fn verify(data: &[u8], stored: u16) -> bool {
    ones_sum(fold(data), stored) == ONES_WORD
}
