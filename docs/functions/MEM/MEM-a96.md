# IotlbRing::pending_count

Function ID: MEM-a96 (domain MEM)

## Tier 1: Beginner

Reads the number of pending device invalidation events. The exactly-one-event discipline of every unmapping and revocation is observable through this counter. O(1) and read-only, total over every ring state.

## Tier 2: Silicon Reality

O(1) counter read. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the count is exact.
2. Truncation: none.
3. Wrapping: the count is bounded by the capacity.
4. Error codes: none; total accessor.
