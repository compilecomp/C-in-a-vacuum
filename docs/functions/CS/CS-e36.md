# proof_send_recv_fifo_conservation

Function ID: CS-e36 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the queue behaves as an exact FIFO: over every interleaving of up to six symbolic sends and receives, each successful receive returns exactly the message that has waited longest, a full queue refuses the send and hands the exact message back, and an empty queue refuses the receive exactly when the model is drained.

## Tier 2: Silicon Reality

Kani bounded model check: one channel of capacity four over a two-endpoint registry, symbolic action bit and message words per step, an independent model array as the order witness, per-step occupancy accounting; unwind twelve; proof-time only, excluded from kernel builds by cfg(kani).

## Silent Failure Checklist

1. Fallbacks: none; rejections are asserted exact, not defaulted.
2. Truncation: none within the six-step bound.
3. Wrapping: queue counters wrap by design; the wrapping occupancy difference is exact for capacities below 2^31.
4. Error codes: QueueFull and QueueEmpty asserted as the only rejection arms on live bound tokens.
