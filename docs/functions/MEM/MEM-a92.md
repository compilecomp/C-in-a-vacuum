# DeviceSpace::window_count

Function ID: MEM-a92 (domain MEM)

## Tier 1: Beginner

Reads the number of currently granted DMA windows, the registry occupancy witness. Tests and proofs observe the fixed-capacity boundary and the revoked-slot reuse through this accessor. O(1) and read-only.

## Tier 2: Silicon Reality

O(1); a counter read. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the count is exact.
2. Truncation: none.
3. Wrapping: the count is bounded by the registry capacity constant.
4. Error codes: none; total accessor.
