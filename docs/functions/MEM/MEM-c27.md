# test_typed_construction_matrix

Function ID: MEM-c27 (domain MEM)

## Tier 1: Beginner

Adversarial typed-slab construction matrix (ticket CEP-105): slot-size constant mismatches against the configuration, tag-store length mismatches in both directions, the tag store cleared at construction (caller garbage never surfaces as a stamp), and distinct types generating distinct tags.

## Tier 2: Silicon Reality

Host test target; offline; boundary distribution at 0, 1, N-1, N, N+1. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every mismatch is a typed refusal.
2. Truncation: the tag store is one u64 per slot exactly.
3. Wrapping: none; plain length arithmetic.
4. Error codes: InvalidArgument and the slab construction taxonomy.
