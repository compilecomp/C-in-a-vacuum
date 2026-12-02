# proof_capacity_exactness

Function ID: CS-e38 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the queue's bound is exact: for any number of sends from zero to one past capacity, every send below capacity succeeds, the send at capacity refuses with the message returned and the queue unchanged, occupancy never exceeds capacity, and draining yields exactly the accepted messages in order before refusing empty.

## Tier 2: Silicon Reality

Kani bounded model check: capacity three, symbolic send count in zero to four, value-distinct messages numbered by send index, per-send occupancy bound and post-drain exactness asserts; unwind eight; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; overflow refuses rather than drops or partially enqueues.
2. Truncation: none; the accepted prefix is delivered whole and in order.
3. Wrapping: u32 queue discipline, exact below 2^31.
4. Error codes: QueueFull exactly at capacity, QueueEmpty exactly at zero.
