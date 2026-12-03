# IotlbRing::enqueue

Function ID: MEM-a94 (domain MEM)

## Tier 1: Beginner

Appends one device invalidation event (the address and its reason) at the ring's tail. A full ring is the typed IotlbFull refusal, which is the fail-closed gate the unmapping and revocation paths check before any mutation. The enqueue itself is O(1) and never overflows: the head and tail indices are bounded by the capacity constant.

## Tier 2: Silicon Reality

O(1) store plus the capacity check. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the full ring refuses instead of dropping the event.
2. Truncation: none; the event is copied whole.
3. Wrapping: the indices are bounded by the capacity, so no wrap can lose an event.
4. Error codes: IotlbFull when the ring is at capacity.
