# proof_checksum_fold_exact

Function ID: NET-b01 (domain NET)

## Tier 1: Beginner

A machine-checked argument that the checksum kernel is exactly right: over every possible slice of up to eight bytes, the shipped fold equals an independently accumulated reference, the complement and verify identities hold, and flipping any single bit of any nonempty slice always breaks verification.

## Tier 2: Silicon Reality

Kani bounded model check: a fully symbolic eight-byte array with a symbolic length (the empty slice included) and a symbolic flip-bit index; the reference accumulates plain u32 pair sums with the carry fold applied once at the end, sharing no code with the shipped in-loop implementation; unwind 16; proof-time only, excluded from kernel builds by cfg(kani).

## Silent Failure Checklist

1. Fallbacks: none; all four identities are asserted exact, not defaulted.
2. Truncation: the symbolic length covers every truncated case up to the eight-byte bound; the odd-tail arm is included.
3. Wrapping: both implementations use wrapping adds with bounded carry folds, so the equivalence covers the full one's-complement domain.
4. Error codes: no typed errors; the harness asserts the identities of the total kernel.
