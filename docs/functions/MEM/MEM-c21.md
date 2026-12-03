# test_iotlb_ring_matrix

Function ID: MEM-c21 (domain MEM)

## Tier 1: Beginner

Adversarial device ring matrix: fresh-state counts, map and grant queue nothing, exactly one event per unmap and revocation with the right address and kind, FIFO drain order across mixed kinds, one generation bump per non-empty drain only, the undersized-buffer refusal, and the ring-full abort with byte-identity until a drain frees the ring.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
