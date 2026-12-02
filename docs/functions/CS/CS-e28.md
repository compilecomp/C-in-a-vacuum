# proof_bitmap_alloc_free_inverse

Function ID: CS-e28 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the allocator is exact: two allocations return distinct in-range data bits (a free hint is honored exactly), the maintained free count equals an independently recounted clear-bit total at every step, freeing succeeds exactly when the bit is set (a double free is the typed rejection with the bytes and state byte-identical), out-of-range indices reject with no mutation, and bounded allocation to exhaustion returns distinct bits and finally nothing with the count at zero.

## Tier 2: Silicon Reality

Kani bounded model check: a sixteen-bit two-byte bitmap with four held metadata bits, symbolic hints over the full u32 domain (the scan wraps), one symbolic free target in the data range, twelve bounded exhaustion rounds with the reference clear-bit recount as the conservation oracle; unwind 32; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is asserted typed and byte-identical.
2. Truncation: the probe and free arms cover the at-the-count boundary exactly.
3. Wrapping: the cursor and candidate wrap modulo the bit count by design; the u32 count is bounded by the tracked range.
4. Error codes: DoubleFree and BlockOutOfRange asserted exact with no mutation; exhaustion is the None return.
