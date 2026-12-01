# RunQueue::dequeue

Function ID: CS-a63 (domain CS)

## Tier 1: Beginner

Takes the next thread to run: the front of the highest-priority non-empty level, first-come-first-served within the level. Returns None when the queue is empty; that None is the caller's signal to run its idle thread, so the idle policy stays outside this crate.

## Tier 2: Silicon Reality

O(PRIORITY_LEVELS) occupancy scan (16 u16 loads worst case, fewer when a high level is non-empty), then an O(1) ring pop: one modulo-reduced load, one clearing store of the vacated slot, one head advance reduced modulo 64, one saturating runnable decrement. The empty case is one 16-iteration scan. Linearization: the entire method is atomic with the call; no intermediate state is observable and failures do not exist on this path.

## Silent Failure Checklist

1. Fallbacks: none; the empty case returns None rather than a placeholder identifier, and the idle-thread policy is the caller's.
2. Truncation: none; the returned identifier is the stored u64 compared exactly.
3. Wrapping: the head advance wraps by explicit modulo CAPACITY_PER_LEVEL; the runnable counter saturates downward; no panic path.
4. Error codes: none; the function is total by design and None is the documented idle handoff, not an error.
