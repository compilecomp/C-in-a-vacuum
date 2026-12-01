# civ-rng proof_entropy_accounting_total

Function ID: CS-b27 (domain CS)

## Tier 1: Beginner

The Kani harness proof_entropy_accounting_total pins the crate's core property mechanically.

## Tier 2: Silicon Reality

Proves accumulate is total and exact over the full u8 claim range: Ok advances samples by one and bits by the claim, InvalidEntropyClaim covers exactly claims above the sample width, EntropyCapExceeded covers exactly the over-cap projections, PoolFull covers exactly the saturated ring, refusals change nothing, and bits never exceed the cap. No kani::assume in the harness.

## Silent Failure Checklist

1. Fallbacks: none; the harness fails (no silent pass) if the property breaks.
2. Truncation: none beyond the declared bounds in the registry entry.
3. Wrapping: none; properties are stated over the bounded model.
4. Error codes: harness failures surface as failed checks, not error codes.
