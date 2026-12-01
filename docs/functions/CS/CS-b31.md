# civ-rng proof_pool_drain_exactness

Function ID: CS-b31 (domain CS)

## Tier 1: Beginner

The Kani harness proof_pool_drain_exactness pins the crate's core property mechanically.

## Tier 2: Silicon Reality

Proves drain_seed consumes exactly the account (SeedMaterial equals the pre-drain samples and bits, counters reset to zero, the next accumulate writes slot zero) or refuses NotEnoughEntropy exactly below the minimum with state unchanged; no panic. One kani::assume bounds the symbolic claim to the legal range (the out-of-range arm is covered by CS-b27).

## Silent Failure Checklist

1. Fallbacks: none; the harness fails (no silent pass) if the property breaks.
2. Truncation: none beyond the declared bounds in the registry entry.
3. Wrapping: none; properties are stated over the bounded model.
4. Error codes: harness failures surface as failed checks, not error codes.
