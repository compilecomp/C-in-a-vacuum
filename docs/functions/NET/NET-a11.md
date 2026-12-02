# test_checksum_fold_matches_reference_vectors

Function ID: NET-a11 (domain NET)

## Tier 1: Beginner

The checksum kernel's known-answer witness: the classic eight-byte example, an odd-length vector (the trailing byte zero-padded), a single byte, the empty slice, the verify identity, and one-bit and wrong-word corruption breaking verification, plus the all-ones word sum corner.

## Tier 2: Silicon Reality

Host-side test witness over fixed stack vectors (the classic example, odd, single, empty, corrupt, and ones-sum corners); pins the same identities the Kani harness NET-b01 proves over the symbolic space.

## Silent Failure Checklist

1. Fallbacks: none; every arm asserts an exact value, never a default.
2. Truncation: the odd-length vector pins the zero-padding rule exactly.
3. Wrapping: the one's-complement corners (all-ones as the zero-residue representative) are asserted, not assumed.
4. Error codes: no typed errors asserted here; the kernel is total and the values are exact.
