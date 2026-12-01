# RunQueue::boost_all

Function ID: CS-a66 (domain CS)

## Tier 1: Beginner

The anti-starvation sweep: moves every waiting thread back to the top level, preserving each level's internal order (the top level's own order first, then each lower level in turn). Fails with a typed error, changing nothing, when more threads are waiting than the top level can hold.

## Tier 2: Silicon Reality

O(1) guard: one comparison of the runnable counter against CAPACITY_PER_LEVEL. On success, exactly one ring pop and one ring push per queued thread: O(population) moves, at most CAPACITY_PER_LEVEL, allocation-free. The move order preserves per-level FIFO, and the concatenation order is level 0 first, then 1 through 15. This is a premise-carrying operation for the documented starvation bound W = B + (K - 1) * Q = 64 + 63 * 4 = 316 ticks with the shipped constants; the conservation premise is registered to Kani harness CS-b19 and the priority premise to CS-b18 (both RUN RESOURCE-LIMITED in the recorded central run; the properties are not established there, so the bound rests on the documented argument plus this test matrix). Populations above the capacity void the bound until the caller drains and retries (ticket CEP-94).

## Silent Failure Checklist

1. Fallbacks: none; the guard runs before any move, so a partial boost cannot exist and a failed boost mutates nothing.
2. Truncation: none; per-level lengths and counters move by exact amounts.
3. Wrapping: ring indices are reduced modulo CAPACITY_PER_LEVEL; the runnable counter is unchanged by construction (population preserved).
4. Error codes: BoostOverflow when the runnable population exceeds CAPACITY_PER_LEVEL; state byte-identical; pinned by test_boost_preserves_multiset_and_order.
