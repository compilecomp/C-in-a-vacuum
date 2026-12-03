# test_iova_mapping_matrix

Function ID: MEM-c18 (domain MEM)

## Tier 1: Beginner

Adversarial device mapping matrix: canonicality and alignment refusals, the pool-exclusion family, the boundary grants (device page 0, the last low page, the upper half, the encodable top), the double-map and transactional rollback byte-comparisons, and the unmap round trip.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
