# test_duplicate_enqueue_refused

Function ID: CS-c45 (domain CS)

## Tier 1: Beginner

A test that a thread already waiting cannot be enqueued again, not into another level and not into its own, and that the refusal is byte-identical while a distinct thread is still accepted.

## Tier 2: Silicon Reality

One seeded thread; duplicate enqueues at level 1 (cross-level) and level 0 (same level) both return DuplicateThread with the full state witness byte-identical; a distinct identifier is then accepted, the runnable count is exact, and the drain returns the two threads in FIFO order.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted.
2. Truncation: none; identifiers compared as full u64.
3. Wrapping: none; the count check uses widened arithmetic.
4. Error codes: DuplicateThread for both duplicate placements; acceptance of the distinct thread proves the queue is not wedged.
