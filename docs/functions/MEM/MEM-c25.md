# test_large_fragmentation_and_coalescing

Function ID: MEM-c25 (domain MEM)

## Tier 1: Beginner

Adversarial fragmentation matrix (ticket CEP-104): the external-fragmentation metric counts exactly the frames stranded across free runs (zero at fresh state and full drain, positive under interleaved frees, returning to zero as neighbors coalesce), free-then-neighbor-free coalesces in both directions, and the largest-free-run scan tracks the true maximum.

## Tier 2: Silicon Reality

Host test target; offline; interleaving-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the metric is the exact difference.
2. Truncation: the run scan visits every region.
3. Wrapping: bounded subtraction by the partition invariant.
4. Error codes: Overflow propagation from the constituent scans.
