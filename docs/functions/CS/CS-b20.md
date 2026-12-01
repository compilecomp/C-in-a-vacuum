# proof_ring_arithmetic_capacity_invariants

Function ID: CS-b20 (domain CS)

## Tier 1: Beginner

A Kani harness proving two things: the queue's ring bookkeeping always stays inside its slot budget on every reachable state, and even deliberately corrupted bookkeeping cannot crash the queue or touch memory outside the owning level's region.

## Tier 2: Silicon Reality

Reachable path: 2 symbolic enqueues and 1 dequeue over symbolic level and identifiers, then a 16-level invariant sweep asserting each level length is at most CAPACITY_PER_LEVEL, each head is inside the level region, and the per-level sum equals the runnable counter. Corruption path: one symbolic level (assumed below PRIORITY_LEVELS) has its head and length set to arbitrary u16 values (full range), then ring_pop, ring_push, level_len, and runnable_count are called: every ring index is reduced modulo CAPACITY_PER_LEVEL into the level's 64-slot region, so no out-of-bounds access and no panic exist; the post-pop head is asserted reduced into the region. Unwind 24 covers the 16-level sweeps. Result: RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; the equation size of the fixed 16x64 geometry exceeds the solver budget; the property is NOT established by that run and is not claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: none; the corrupted-metadata path is a deliberate adversary, not a fallback.
2. Truncation: none; indices are usize with explicit modulo reduction.
3. Wrapping: arbitrary u16 head and length values cannot overflow the index arithmetic because every index is reduced modulo CAPACITY_PER_LEVEL before use; counters saturate.
4. Error codes: the queries return typed errors only for out-of-range level arguments; the ring primitives are total by the modulo reduction.
