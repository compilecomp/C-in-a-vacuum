# civ-rng proof_derive_salt_determinism

Function ID: CS-b30 (domain CS)

## Tier 1: Beginner

The Kani harness proof_derive_salt_determinism is registered for the crate's core derivation property; its recorded run hit the environment's solver budget and did not establish it (honest non-claim, ticket CIV-1 rerun scope).

## Tier 2: Silicon Reality

Proves derive_salt is deterministic over equal material (including separately built slices) and exactly domain-separated: for distinct domains with the same seed the two Results are never equal, ruling out both the accepted-salt collision and the shared zero-salt refusal; no panic over the bounded space. No kani::assume. Recorded run status (2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): RUN RESOURCE-LIMITED, the solver exceeded the 200 s budget during the seed fold, so the property is not claimed by that run (registry CS-b30, evidence class E0; log verification/evidence/kani/proof_derive_salt_determinism.log); the unit test's golden vectors are the current mechanical pin.

## Silent Failure Checklist

1. Fallbacks: none; the harness fails (no silent pass) if the property breaks.
2. Truncation: none beyond the declared bounds in the registry entry.
3. Wrapping: none; properties are stated over the bounded model.
4. Error codes: harness failures surface as failed checks, not error codes.
