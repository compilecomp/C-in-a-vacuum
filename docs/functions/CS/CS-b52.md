# proof_child_index_integrity

Function ID: CS-b52 (domain CS)

## Tier 1: Beginner

A Kani harness proving that the intrusive child index stays chain-consistent: after any bounded capability operation, every derived capability that still has a live parent is a member of that parent's child chain with symmetric links, and every chain holds only the live children of its owner.

## Tier 2: Silicon Reality

Bounded model check over a 3-slot table with one symbolic operation from the four-operation space (alloc, derive, revoke, revoke_subtree) with symbolic handles, rights, and objects; unwind 10. Pins four structural obligations the O(revoked) cascade walk and the O(1) guarded unlink rely on (crate invariant 6): every recorded link resolves to an in-bounds slot; a chain member with a live parent answers its position symmetrically (a recorded prev has the matching next, a head answers the chain head); every allocated slot's child chain holds only allocated slots whose recorded parent is exactly that slot with the live generation; and no chain repeats a slot. Verified on the recording environment (2 vCPU, 4 GiB): 1001 properties, 0 failed, 39 unreachable; evidence in verification/evidence/kani/. Longer operation sequences and larger tables are the declared resource-limited family.

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (3 slots, one symbolic operation) is declared in the registry entry.
3. Wrapping: parent-liveness comparisons use the same wrapping-generation guard as the kernel paths, with the documented TM-3 wrap residual.
4. Error codes: a broken precondition panics the harness; a property violation aborts cargo kani with a counterexample.
