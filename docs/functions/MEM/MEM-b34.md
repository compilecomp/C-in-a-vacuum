# proof_large_partition_and_inverse

Function ID: MEM-b34 (domain MEM)

## Tier 1: Beginner

Kani harness proving the large-object registry's core invariants over bounded symbolic requests (ticket CEP-104): the frame partition is exact (every frame covered by exactly one region), the accounting conserves (live frames plus free frames equals the arena total), and free-then-alloc is the coalescing inverse (an alloc after a free can always reuse the freed frames through the coalesced run).

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; four-frame arena (16384 bytes) with a three-entry registry, symbolic requests in the 2049..=16384 and 2049..=8192 windows, at most two symbolic allocations per harness; VERIFIED on the recorded 2026-12-03 run (kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the partition assertion is exact.
2. Truncation: the model arena is bounded; larger geometries are unit-covered.
3. Wrapping: checked arithmetic asserted directly.
4. Error codes: the typed HeapError taxonomy on every refusal arm.
