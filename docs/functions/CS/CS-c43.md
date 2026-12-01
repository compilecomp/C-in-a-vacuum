# test_level_bounds_rejected_transactionally

Function ID: CS-c43 (domain CS)

## Tier 1: Beginner

A test that out-of-range level numbers are refused on both enqueue and level_len, that each refusal leaves the queue byte-identical, and that the queue still works afterwards.

## Tier 2: Silicon Reality

A seeded queue (one thread at level 0) is snapshot; enqueue at level 16 and at level 255 and level_len at level 16 all return LevelOutOfRange; the full state witness (runnable, watermark, heads, lens, and all 1024 slots) is compared for equality; the queue then drains the seeded thread exactly and returns None.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted.
2. Truncation: none; the u8 level is widened before comparison.
3. Wrapping: none; no arithmetic on this path.
4. Error codes: LevelOutOfRange for both operations on both boundary (16) and extreme (255) levels; state-identity failure fails the test.
