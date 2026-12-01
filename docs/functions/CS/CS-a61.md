# RunQueue::new

Function ID: CS-a61 (domain CS)

## Tier 1: Beginner

Builds an empty run queue over caller-provided memory. Give it a u64 slice of exactly PRIORITY_LEVELS * CAPACITY_PER_LEVEL slots (1024 at the shipped constants); it either returns a ready empty queue or a typed error. Every slot is cleared first so no stale identifier can ever be observed.

## Tier 2: Silicon Reality

O(1) structural validation: one saturating multiply of the two level constants and one length comparison. Then one O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) clearing pass, 1024 u64 stores (8 KiB) at the shipped constants; the pass is a lower bound for a deterministic fresh state over caller-supplied memory. Failed validation writes nothing. Memory: the queue borrows the slice and owns 2 * PRIORITY_LEVELS + 2 u16 counters; no allocation.

## Silent Failure Checklist

1. Fallbacks: none; construction either succeeds or returns an error with no partial state (no writes on the error path).
2. Truncation: none; the backing length is compared as usize against the computed requirement before any cast.
3. Wrapping: the requirement is computed with saturating_mul; 16 * 64 = 1024 is far below usize::MAX, so saturation is unreachable for any real slice.
4. Error codes: InvalidArgument exactly when the length differs from PRIORITY_LEVELS * CAPACITY_PER_LEVEL (zero-length and oversized included); classification pinned by test_fresh_queue_empty_and_backing_validated.
