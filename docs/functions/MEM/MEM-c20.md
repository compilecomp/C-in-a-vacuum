# test_dma_window_matrix

Function ID: MEM-c20 (domain MEM)

## Tier 1: Beginner

Adversarial DMA window matrix: argument validation refusals, the overlap families (same base, interior, spanning, adjacent non-overlapping), the window-over-page and page-inside-window conflict scan both directions, the registry capacity boundary, revocation handles and refusals, and the ring-full abort keeping the window granted.

## Tier 2: Silicon Reality

Host test target; offline; Reality-Curve-dominant distribution with boundary cases at 0, 1, N-1, N, N+1, and MAX; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
