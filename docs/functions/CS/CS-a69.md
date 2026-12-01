# RunQueue::runnable_count

Function ID: CS-a69 (domain CS)

## Tier 1: Beginner

How many threads are waiting in this queue right now, summed over all levels. One number, read instantly.

## Tier 2: Silicon Reality

One u16 load; O(1) maintained field, updated only by the enqueue and pop paths (dequeue and steal decrement, enqueue increments; demotion and boost preserve it). The invariant runnable_count == sum of per-level lengths is asserted by the accounting assertions across the test matrix; the registered mechanical check is Kani harness CS-b20 (RUN RESOURCE-LIMITED in the recorded central run), making counter drift a detected defect rather than a silent failure once discharged. The counter's ceiling is the total capacity PRIORITY_LEVELS * CAPACITY_PER_LEVEL = 1024, well inside u16.

## Silent Failure Checklist

1. Fallbacks: none; a maintained counter, not a recomputed sum, so there is no fallback path; drift is caught by the two-source witness (state and level_len).
2. Truncation: none; u16 covers the 1024-slot total capacity.
3. Wrapping: the increments and decrements saturate; saturation is unreachable inside the capacity invariant.
4. Error codes: none; total accessor.
