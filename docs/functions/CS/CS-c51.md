# test_steal_exactness_transactionality_watermark

Function ID: CS-c51 (domain CS)

## Tier 1: Beginner

A test that stealing takes exactly one thread (the best one) and leaves the rest in order, that every failing operation in the matrix leaves the queue byte-identical, and that the watermark is the maximum observed population and never decreases.

## Tier 2: Silicon Reality

Steal exactness: three threads at level 1, can_steal true, steal returns the head; the runnable count drops by exactly one; the drain then returns the remaining two in FIFO order and further steals return None. Transactionality: a two-thread queue rejects an out-of-range level, a duplicate, a missing demote target, and an out-of-range level query, and a 64-thread level rejects an enqueue, each with the full state witness byte-identical. Watermark: three enqueues set the mark to 3; a dequeue leaves it; a refill to 3 leaves it; a fourth push raises it to 4.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted, including three full state-identity comparisons.
2. Truncation: none; counters compared as widened usize/u16 exactly.
3. Wrapping: watermark arithmetic uses saturating counters upstream; the test pins monotonicity.
4. Error codes: the rejection classes are asserted as errors and the state-identity comparisons make every failure visible; None on empty steal is asserted, not silent.
