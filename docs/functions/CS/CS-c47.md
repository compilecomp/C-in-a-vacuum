# test_fifo_within_level_exact

Function ID: CS-c47 (domain CS)

## Tier 1: Beginner

A test that threads waiting at one level come out in exactly the order they went in.

## Tier 2: Silicon Reality

Six identifiers are enqueued at one mid level; the six dequeues are asserted to return exactly the enqueue order, then None. The single-level seed isolates within-level FIFO from cross-level priority.

## Silent Failure Checklist

1. Fallbacks: none; every element of the sequence is asserted.
2. Truncation: none; identifiers compared as full u64.
3. Wrapping: none; pure drain.
4. Error codes: none; the drain path is total; any reordering fails the test.
