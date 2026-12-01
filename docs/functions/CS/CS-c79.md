# test_deferred_work_ring

Function ID: CS-c79 (domain CS)

## Tier 1: Beginner

A test that deferred lines enqueue FIFO through raises, a full ring refuses the whole raise transactionally, the drain returns the items in enqueue order with fidelity, a partial drain is bounded by the sink, and a zero-length backing store is refused.

## Tier 2: Silicon Reality

Pins the ring contract end to end: four enqueues with exact order, a fifth raise refused with DeferredFull while the accounting and the occupancy are byte-identical, a one-slot sink draining exactly the oldest item, the remainder draining in order, an empty ring draining zero, and DeferredQueue::new refusing the degenerate backing.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: sink slots beyond the taken count keep their prior contents (asserted for the untouched fourth slot).
3. Wrapping: none.
4. Error codes: DeferredFull for the exhausted ring; InvalidArgument for the zero-length backing.
