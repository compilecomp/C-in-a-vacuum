# IotlbRing::generation

Function ID: MEM-a97 (domain MEM)

## Tier 1: Beginner

Reads the drain generation: a counter that advances exactly once per non-empty drain, so a consumer can distinguish an empty ring that was never drained from one that was. Read-only and O(1), total over every ring state.

## Tier 2: Silicon Reality

O(1) counter read. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the generation is exact.
2. Truncation: none.
3. Wrapping: the u64 generation does not wrap within any declared bound.
4. Error codes: none; total accessor.
