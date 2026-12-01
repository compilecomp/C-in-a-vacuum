# test_capacity_exhaustion_is_exact

Function ID: CS-c44 (domain CS)

## Tier 1: Beginner

A test that a level accepts exactly CAPACITY_PER_LEVEL threads and refuses the next one, changing nothing, and that the freed slot is reusable in FIFO position.

## Tier 2: Silicon Reality

64 distinct identifiers fill level 1 (each enqueue asserted Ok); level_len is exactly 64; the 65th enqueue returns LevelFull with the full state witness byte-identical; one dequeue frees the head; a re-enqueue lands at the tail (level_len back to 64) and the next dequeue returns the second filler identifier, pinning the FIFO position of the recycled slot.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted.
2. Truncation: none; counts compared as u16/usize exactly.
3. Wrapping: filler identifiers are generated with u64 increments from a named base (100..163); no wrap.
4. Error codes: LevelFull exactly at the 65th enqueue; reusability asserted by the successful re-enqueue.
