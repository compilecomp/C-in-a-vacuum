# TlbRing::drain_into

Function ID: MEM-a40 (domain MEM)

## Tier 1: Beginner

Hands every pending invalidation event to the caller's buffer in FIFO order and returns how many. The buffer must hold the whole batch: a smaller one is a typed error and drains nothing. A drain that removed at least one event advances the generation counter exactly once; draining an empty ring succeeds with zero and changes nothing.

## Tier 2: Silicon Reality

O(pending) copies plus O(1) bookkeeping, with the capacity check up front so a batch is never split (a partial drain would divide one shootdown batch in two without a generation boundary). The generation is the monotonic batch number the shootdown coordinator waits on; it bumps once per non-empty drain and never on refusal. The ring capacity is 16 (the named configuration constant RING_CAPACITY); the model is single-CPU queue discipline, with the multiprocessor IPI protocol declared UNDEFINED for the kernel-core increment.

## Silent Failure Checklist

1. Fallbacks: none; the returned count equals the events actually delivered, no loss and no duplication.
2. Truncation: a short buffer is refused wholesale rather than partially filled.
3. Wrapping: head and length stay at most the capacity; the generation is u64 and cannot wrap within the model's lifetime.
4. Error codes: InvalidArgument when the buffer is smaller than the pending count; nothing is drained and the generation is unchanged on that path.
