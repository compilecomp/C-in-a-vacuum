# test_translate_fail_closed_matrix

Function ID: MEM-c19 (domain MEM)

## Tier 1: Beginner

Adversarial translate matrix: ungranted space fails closed across the whole address space, window interiors translate to themselves with granted permissions, revoked windows fail closed, and structurally impossible entries classify.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
