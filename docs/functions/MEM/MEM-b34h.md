# lp_assert_partition

Function ID: MEM-b34h (domain MEM)

## Tier 1: Beginner

The partition walker shared by the large-object harnesses (helper of MEM-b34, ticket CEP-104): walks the region registry asserting every frame is covered exactly once by allocated and free runs, no two free runs are adjacent, and the accounting sums conserve; a violated assertion aborts the harness with a counterexample.

## Tier 2: Silicon Reality

O(registry^2) in the adjacency check over the bounded proof registry; proof-time only (cfg(kani)). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the assertions are exact.
2. Truncation: every region is visited.
3. Wrapping: the sums are asserted to conserve.
4. Error codes: none; assertion failure is the harness abort.
