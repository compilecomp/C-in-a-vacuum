# RunQueue::enqueue

Function ID: CS-a62 (domain CS)

## Tier 1: Beginner

Adds one thread identifier to a priority level's waiting line. The level must be a valid level number (below 16), the thread must not already wait anywhere in this queue, and the level must have room (64 identifiers). Any violation returns a typed error and leaves the queue exactly as it was.

## Tier 2: Silicon Reality

O(1) range and capacity checks, then an O(1)-expected membership probe of the tid-keyed map (one splitmix64 mix and a probe sequence of expected constant length under the 50-percent load-factor ceiling; ticket CEP-93, closed at this increment), then on success one ring write at (head + len) mod 64 inside the level's owned region, one O(1)-expected map insert, one saturating runnable increment, and one watermark max. Error precedence: LevelOutOfRange, then DuplicateThread, then LevelFull; every rejection leaves the queue (map included) byte-identical.

## Silent Failure Checklist

1. Fallbacks: none; rejections perform no writes (the watermark updates only after the ring write).
2. Truncation: the u8 level is widened with usize::from before the bounds check; no narrowing conversions.
3. Wrapping: the write index is reduced modulo CAPACITY_PER_LEVEL before use; the counters use saturating_add; all arithmetic is panic-free by construction.
4. Error codes: LevelOutOfRange, DuplicateThread, and LevelFull with the documented precedence; pinned by test_level_bounds_rejected_transactionally, test_duplicate_enqueue_refused, and test_capacity_exhaustion_is_exact.
