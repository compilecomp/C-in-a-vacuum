# DeviceSpace::iotlb

Function ID: MEM-a86 (domain MEM)

## Tier 1: Beginner

Read-only witness of the device invalidation ring: the pending count and the generation counter. Callers observe the exactly-one-event and generation-bump invariants through this accessor without any mutation surface. O(1) reference access.

## Tier 2: Silicon Reality

O(1); a reference to the owned ring. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the witness is exact.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; total accessor.
