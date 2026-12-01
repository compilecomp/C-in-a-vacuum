# test_stats_invariant_lcg_interleavings

Function ID: MEM-c11 (domain MEM)

## Tier 1: Beginner

A test that runs a 4096-step deterministic LCG interleaving of allocations and frees and asserts the accounting invariant, counter-metadata agreement, and live-handle distinctness after every step.

## Tier 2: Silicon Reality

A 64-bit Knuth-parameter LCG (documented constants, no external dependency) drives the operation choice and the victim pick; a fixed tracker array is the live-set oracle; after every step the test asserts live plus free equals capacity, the counter equals the metadata popcount, and a u16 seen-bitmask over the tracker shows no two live handles share a slot. The sequence is deterministic, so any regression reproduces exactly. This is the unbounded-sequence complement to the bounded Kani interleavings.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the victim pick reduces the LCG word modulo the fixed capacity.
3. Wrapping: the LCG uses wrapping multiplication and addition by definition; the slab path stays inside checked arithmetic.
4. Error codes: allocation failure is legal only when the slab is full; frees of tracked handles must always succeed.
