# test_reap_closes_tid_and_reuse

Function ID: CS-c39 (domain CS)

## Tier 1: Beginner

Checks that reap closes the identifier permanently, that a reused slot carries the advanced generation, that the free list hands out reaped slots in LIFO order, and that refilling reports exhaustion again.

## Tier 2: Silicon Reality

O(SLOTS) test steps over a four-slot table: one teardown cycle with the freed slot index and both post-reap classifications pinned, a fill to exhaustion, two more teardowns, and two respawns whose slot order proves the LIFO free list, with the counter and popcount witnesses agreeing at the end.

## Silent Failure Checklist

1. Fallbacks: none; every reuse outcome is asserted exactly.
2. Truncation: none.
3. Wrapping: the generation advance of exactly one is pinned on every reuse.
4. Error codes: TidEmpty while the slot is free, StaleTid after reuse, TableFull at capacity.
