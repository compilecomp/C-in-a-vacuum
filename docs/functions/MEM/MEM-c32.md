# test_typed_port_boundary

Function ID: MEM-c32 (domain MEM)

## Tier 1: Beginner

Adversarial port-boundary matrix (ticket CEP-105): the untyped free path resets the stamp to null (no stale stamp survives into a slot's next epoch), the read-only slab view exposes the counters, and the wrapper's state witness covers meta and tags together for transactional comparisons.

## Tier 2: Silicon Reality

Host test target; offline. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the stamp invariant is asserted directly.
2. Truncation: the witness covers every slot.
3. Wrapping: the epoch arithmetic is exact.
4. Error codes: the slab taxonomy.
