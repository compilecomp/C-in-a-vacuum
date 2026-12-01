# test_free_refuses_forged_and_stale_handles

Function ID: MEM-c09 (domain MEM)

## Tier 1: Beginner

A test that refuses a double free transactionally, refuses the stale handle after slot reuse, and refuses five classes of forged raw u64 handles on both the free and the access path with state unchanged.

## Tier 2: Silicon Reality

The forged matrix covers the end-sentinel shape (u64::MAX), high-bits garbage, an out-of-range index, an in-range-but-free slot, and a forged generation on a live slot; each value is fed to free and slot_mut and must classify into the three fail-closed variants while the control-state tuple (counter, free head, popcount) stays bit-for-bit equal. The stale case reuses the freed slot first so the generation mismatch is exercised on a live slot, the strongest form.

## Silent Failure Checklist

1. Fallbacks: none; every refusal must be typed, and the state comparison catches silent degradation.
2. Truncation: the high-bits value decodes to a valid index with a forged generation, proving high-bit input is validated, not masked.
3. Wrapping: none.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle; Kani harness MEM-b09 covers the full u64 space.
