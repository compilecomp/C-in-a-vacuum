# proof_cascade_closes_descendants

Function ID: CS-b05 (domain CS)

## Tier 1: Beginner

A Kani harness proving that after a cascade revokes a three-level derivation chain, no member of the chain resolves again and reuse cannot revive any of them.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table with a symbolic-object root, a full-rights three-level chain (root, child, grandchild), and a capacity-sized worklist; unwind 16 covers the discovery scan. Pins the exact revoked count (3), fail-closed lookup for all three handles, counter and popcount agreement at zero, and post-reuse staleness of the root handle. Evidence class E2 within the declared bound; deeper trees and partial-rights chains are covered by the adversarial unit matrix (test_cascade_invalidates_descendants, test_cascade_siblings_survive).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (4 slots, 3-level chain) is declared in the registry entry.
3. Wrapping: the post-reuse stale assertion exercises the generation-advance path with the documented TM-3 wrap residual.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
