# IotlbRing::drain_into

Function ID: MEM-a95 (domain MEM)

## Tier 1: Beginner

Drains the pending events in FIFO order into the caller's buffer and bumps the generation once for a non-empty drain. A buffer smaller than the pending count is the typed InvalidArgument refusal and drains nothing, so a partial drain is impossible. The FIFO order preserves the completion ordering of the invalidation obligations.

## Tier 2: Silicon Reality

O(pending) copies; O(1) refusal on the undersized buffer. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the refusal drains nothing rather than a prefix.
2. Truncation: the buffer is validated against the pending count first.
3. Wrapping: the indices are bounded by the capacity constant.
4. Error codes: InvalidArgument for an undersized buffer.
