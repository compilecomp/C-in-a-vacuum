# RunQueue::watermark

Function ID: CS-a70 (domain CS)

## Tier 1: Beginner

The busiest this queue has ever been: the highest simultaneous waiting-thread count observed since construction. It never decreases, even when threads leave.

## Tier 2: Silicon Reality

One u16 load; O(1). Updated only on successful enqueue via a maximum against the current runnable count; dequeue, demotion, boost, and steal never lower it. There is no reset operation: a new queue is the reset. The value is bounded by the total capacity 1024 (u16 is exact). Intended consumer: backing-store sizing for the per-CPU composition (one backing per CPU).

## Silent Failure Checklist

1. Fallbacks: none; a maintained high-water mark with a single update site (the enqueue success path).
2. Truncation: none; u16 covers the 1024-slot total capacity.
3. Wrapping: the watermark only takes maxima of saturating counter values; no wrap path.
4. Error codes: none; total accessor.
