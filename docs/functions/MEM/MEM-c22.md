# test_large_construction_matrix

Function ID: MEM-c22 (domain MEM)

## Tier 1: Beginner

Adversarial large-object construction matrix (ticket CEP-104): exact-multiple acceptance at one and many frames, arena and region-table length mismatches in both directions, non-frame-multiple arenas, the live/free interleaved region-table layout, and the initial whole-arena free run.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed HeapError taxonomy (InvalidArgument, BackingMismatch, Overflow).
