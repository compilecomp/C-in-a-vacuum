# DeviceSpace::drain_iotlb

Function ID: MEM-a85 (domain MEM)

## Tier 1: Beginner

Drains pending device invalidation events in FIFO order into the caller's buffer. An undersized buffer is a typed refusal that drains nothing, keeping partial drains impossible. The drain is the model of the shootdown completion boundary: a revocation or unmap is only observable as complete once its event has been drained.

## Tier 2: Silicon Reality

O(pending) copies; O(1) refusal on an undersized buffer. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the refusal drains nothing rather than a prefix.
2. Truncation: the buffer size is validated against the pending count first.
3. Wrapping: the ring indices are bounded by the capacity constant.
4. Error codes: InvalidArgument for an undersized buffer.
