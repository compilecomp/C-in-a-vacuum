# test_exhaustion_exactness_and_lifo_reuse

Function ID: MEM-c08 (domain MEM)

## Tier 1: Beginner

A test that allocates every slot, asserts exhaustion arrives exactly one allocation later, and asserts free-then-alloc reuses the exact freed slot with the advanced generation.

## Tier 2: Silicon Reality

Sixteen slots of 32 bytes: the fill loop tracks a distinct-slot bitmask and exact counters at every step, the middle slot is freed and its reuse compared by index and generation, exhaustion is re-asserted after the reuse, and the drain phase frees every other tracked handle and empties the slab. The first allocation is pinned to slot zero, so the ascending-order construction contract is also covered.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: the generation comparison uses the pre-free generation plus one.
4. Error codes: Exhausted is asserted exactly at the two boundaries; any other failure aborts the test.
