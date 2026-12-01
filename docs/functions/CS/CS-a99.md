# DeferredQueue::enqueue

Function ID: CS-a99 (domain CS)

## Tier 1: Beginner

Appends one deferred work item at the ring tail in FIFO order; a full ring refuses the enqueue with DeferredFull and writes nothing.

## Tier 2: Silicon Reality

The tail index is (head + len) modulo the fixed capacity, so the ring is allocation-free and O(1). The refusal is the loud exhaustion: the owning raise path relies on its transactionality to guarantee that a failed enqueue leaves the event accounting untouched (pinned by Kani harness CS-b36). The item is copied as-is: its line identifier is untrusted at drain time and fails closed at the consumer's resolution.

## Silent Failure Checklist

1. Fallbacks: none; exhaustion is a typed error, never a silent drop or overwrite of the oldest item.
2. Truncation: none; the item is copied whole.
3. Wrapping: head plus len cannot overflow usize for a capacity bounded by memory (at most isize::MAX bytes).
4. Error codes: DeferredFull exactly when occupancy equals capacity; no slot is written on that path.
