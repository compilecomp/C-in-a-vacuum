# test_demotion_preserves_membership

Function ID: CS-c48 (domain CS)

## Tier 1: Beginner

A test that demotion moves exactly one thread one level down to the tail, keeps everyone left behind in order, refuses missing threads, keeps bottom-level threads at the bottom tail, and refuses a full destination without mutating.

## Tier 2: Silicon Reality

Three threads at level 2: demote of an absent identifier returns NotQueued byte-identically; demote of the middle thread leaves level 2 with two threads (order preserved), level 3 with one, and the drain order A, C, then B. Bottom case: two threads at level 15, demotion of the head re-enters it at the tail (drain B then A). Capacity case: a full level 3 (64 threads) rejects the demotion of a level-2 thread with LevelFull, byte-identically.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted, including both state-identity comparisons.
2. Truncation: none; offsets and levels are usize internally.
3. Wrapping: the successor shift is modulo-reduced into the level region; lengths saturate.
4. Error codes: NotQueued for the absent identifier and LevelFull for the full destination, both byte-identical.
