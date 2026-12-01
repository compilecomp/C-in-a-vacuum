# civ-rng proof_adaptive_proportion_verdict_total

Function ID: CS-b29 (domain CS)

## Tier 1: Beginner

The Kani harness proof_adaptive_proportion_verdict_total pins the crate's core property mechanically.

## Tier 2: Silicon Reality

Proves the adaptive-proportion verdict equals an independent tumbling-window reference on every observation of a symbolic 40-sample stream: Unhealthy exactly when the first sample recurs more than the cutoff, with no panic. No kani::assume.

## Silent Failure Checklist

1. Fallbacks: none; the harness fails (no silent pass) if the property breaks.
2. Truncation: none beyond the declared bounds in the registry entry.
3. Wrapping: none; properties are stated over the bounded model.
4. Error codes: harness failures surface as failed checks, not error codes.
