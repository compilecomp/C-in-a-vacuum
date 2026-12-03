# proof_cascade_collects_exactly_subtree

Function ID: CS-b53 (domain CS)

## Tier 1: Beginner

A Kani harness proving that the child-index cascade revokes exactly the parent-link-defined subtree: for every choice of cascade root over a fixed derivation forest (or an unresolvable handle), the revoked count matches the independent reference and nothing else in the table changes.

## Tier 2: Silicon Reality

Bounded model check over a deterministic 2-slot derivation forest (root, one child) with a symbolic three-way selector applying a CONCRETE cascade root per arm (the root cascade, the child cascade, or an unresolvable stale handle); unwind 10. The reference is the closed parent-link enumeration REFERENCE_SUBTREE_SIZES ([2, 1]) — the count of slots whose recorded parent-raw chain reaches the named root with matching live generations — which is independent of the child-index mechanism under test. Pins the exact revoked count per arm, the accounting counter and popcount dropping by exactly the reference size, and bit-for-bit state preservation on the unresolvable arm. Fully symbolic handles and larger forests are the declared resource-limited family (the symbolic-index array surgery is what exceeds the recording environment's memory, not the property). Evidence in verification/evidence/kani/.

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (2-slot forest, concrete-handle arms) is declared in the registry entry.
3. Wrapping: the unresolvable arm exercises the generation-mismatch classification; the TM-3 wrap residual is unchanged.
4. Error codes: a broken precondition panics the harness; a property violation aborts cargo kani with a counterexample.
