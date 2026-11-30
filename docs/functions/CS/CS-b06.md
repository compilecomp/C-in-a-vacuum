# proof_free_list_covers_free_slots

Function ID: CS-b06 (domain CS)

## Tier 1: Beginner

A Kani harness proving the free list always covers exactly the free slots, once each, with no allocated slot on it, over symbolic operation sequences.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table with four nondeterministically chosen operations (alloc, revoke, or a chain walk); the walk follows free_head through next_free tracking a visited bitmask, and asserts every visited slot is free, none repeats, the walk length equals capacity minus allocated, and counter and popcount agree. Unwind 16 covers the 4-step operation loop and the 4-entry chain walk. This is the integrity invariant the O(1) allocation path (ticket CEP-13) depends on; a violated chain would surface as a lost slot (silent capacity leak) or a double allocation.

## Silent Failure Checklist

1. Fallbacks: none; the chain walk is an independent witness, not reuse of allocator logic.
2. Truncation: none; the bitmask exactly covers the 4-slot bound.
3. Wrapping: the walk terminates at the None link; a cycle would trip the revisit assertion.
4. Error codes: assertion failures abort cargo kani with a counterexample; a bound escape surfaces as an unwind failure, never as a pass.
