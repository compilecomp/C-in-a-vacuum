# test_drain_is_strict_priority_order

Function ID: CS-c46 (domain CS)

## Tier 1: Beginner

A test that a queue holding threads at several levels always hands out every level-zero thread first, then level one, then level two, then level three, first-come-first-served inside each level.

## Tier 2: Silicon Reality

Six threads are seeded in a mixed order across levels 0, 1, 2, and 3 (two per level for 0 and 2, one each for 1 and 3); the drain sequence is asserted element-by-element as [B, F, C, A, D, E] (level 0 FIFO, then level 1, then level 2 FIFO, then level 3), followed by None and can_steal false. This is the concrete complement of Kani harness CS-b18.

## Silent Failure Checklist

1. Fallbacks: none; every element of the sequence is asserted.
2. Truncation: none; identifiers compared as full u64.
3. Wrapping: none; pure drain.
4. Error codes: none; the drain path is total; any deviation in order fails the test.
