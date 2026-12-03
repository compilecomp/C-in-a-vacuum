# test_large_alloc_free_lifecycle

Function ID: MEM-c24 (domain MEM)

## Tier 1: Beginner

Adversarial large-object lifecycle matrix (ticket CEP-104): exact-fit reuse without split, first-fit split with the remainder staying free, fill-drain-refill over the whole arena, multi-region interleavings with coalescing on every free, generation advances per free (stale handles refused), and accounting conservation at every observation point.

## Tier 2: Silicon Reality

Host test target; offline; interleaving-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the mirror accounting is exact.
2. Truncation: none; the run records are the exact allocations.
3. Wrapping: generation arithmetic wraps in the u32 domain by design.
4. Error codes: the handle taxonomy (InvalidSlot, SlotNotLive, StaleHandle) on forged and stale presentations.
