# proof_accounting_invariant_and_write_bounds

Function ID: MEM-b10 (domain MEM)

## Tier 1: Beginner

A Kani harness proving live plus free equals capacity, the counter agrees with the metadata popcount, and the free list covers exactly the free slots after every operation of a bounded interleaving, with zero-on-alloc and poison-on-free writes staying inside the slot.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot, 16-byte slab with both security modes on and at most 4 symbolic operations: the zero mode is checked byte-by-byte on every fresh allocation, the poison mode is checked over the slot body (bytes 8..16, behind the eight-byte link) after every tracked free, and a free-list walker follows the links stored in the free slots' own bytes, asserting domain, no repeats, and no live slot on the list, then comparing the listed count with free_count. Unwind 28 covers the 16-byte fill loops. Evidence class E2 within the bound.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none; the walk is bounded by the model capacity.
3. Wrapping: link values are asserted in-domain before narrowing to u32.
4. Error codes: the walker's unwrap only runs on the in-bounds link read the same harness proves; any escape aborts cargo kani.
