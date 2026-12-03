# test_frontend_construction_matrix

Function ID: MEM-c33 (domain MEM)

## Tier 1: Beginner

Adversarial front-end construction matrix (ticket CEP-106): exact-sum acceptance over enabled/disabled mixes (the full nine-class table, a single first, middle, or last class), the capacity-at-ceiling exact-sum refusal, the all-disabled refusal, arena and metadata length mismatches in both directions (one byte and one slot of drift), the disabled-class carve (allocation fails closed Exhausted, the witness reports the disabled zero), and zero-on-alloc propagation into every carved slab.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every mismatch is a typed refusal before any write.
2. Truncation: the exact-sum rule leaves no slack bytes.
3. Wrapping: checked region and total arithmetic.
4. Error codes: InvalidArgument, BackingMismatch, Exhausted.
