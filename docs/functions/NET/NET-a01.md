# checksum::fold

Function ID: NET-a01 (domain NET)

## Tier 1: Beginner

Computes the classic sixteen-bit internet checksum of a run of bytes: bytes are paired big-endian into words, the words are summed with wraparound carry folded back in at every step, and an odd trailing byte counts as the high half of a final word. Never fails: every slice, including empty and odd-length ones, folds to a value.

## Tier 2: Silicon Reality

O(length) single pass: one load, one shift-or word formation, one wrapping add, and one end-around carry fold per pair; two u32 registers, no allocation, the loop is the only branch. The result is the canonical one's-complement representative (a zero residue yields all-ones when any byte is nonzero).

## Silent Failure Checklist

1. Fallbacks: none; total over every slice, and the end-around fold inside the loop keeps the u32 accumulator bounded so no input can panic.
2. Truncation: an odd trailing byte is zero-padded to a whole word, never cut.
3. Wrapping: adds wrap by design (one's-complement modulus 65535); the carry fold bounds every intermediate value.
4. Error codes: none; the codec modules map a failed comparison at their gates to the typed ChecksumMismatch.
