# proof_alloc_free_inverse_and_uniqueness

Function ID: MEM-b07 (domain MEM)

## Tier 1: Beginner

A Kani harness proving bounded alloc/free sequences keep live handles distinct, keep the counter equal to the tracked live set, and make free of every tracked handle succeed.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot, 16-byte slab and at most 4 nondeterministic operations chosen by a symbolic u8; a fixed-size tracker array is the allocation-free live-set oracle, a seen-bitmask checks slot distinctness after every step, and the drain phase proves every surviving handle frees and free(alloc()) succeeds. Unwind 16 covers the tracker, distinctness, drain, and construction loops. Evidence class E2 within the declared bound; the adversarial LCG matrix (MEM-c11) is the unbounded-sequence complement.

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (4 slots, 4 steps) is declared in the registry entry.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
