# IotlbRing::new

Function ID: MEM-a93 (domain MEM)

## Tier 1: Beginner

Constructs the empty device invalidation ring: zero pending events and the zeroth generation. Total and allocation-free; the capacity is the compile-time constant sixteen, and the fixed-size storage is initialized by value.

## Tier 2: Silicon Reality

O(capacity) value initialization, no allocation. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; construction is total.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none.
