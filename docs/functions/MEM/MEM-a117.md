# LargeObjectRegistry::region_bounds

Function ID: MEM-a117 (domain MEM)

## Tier 1: Beginner

Computes a run's byte bounds in the arena with checked arithmetic (ticket CEP-104): every arena byte access funnels through one checked (start, end) computation, so absurd geometries classify as typed errors instead of wrapping; both error arms are unreachable within the validated construction invariant and are retained defense.

## Tier 2: Silicon Reality

O(1); two multiplications, one addition, two domain conversions, one comparison; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the bounds are exact or refused.
2. Truncation: the range is the run's exact frame extent.
3. Wrapping: checked u64 widening of the frame products and sums.
4. Error codes: Overflow and InvalidSlot as retained defense.
