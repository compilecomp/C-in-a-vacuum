# derive::derive_salt

Function ID: CS-a88 (domain CS)

## Tier 1: Beginner

Folds the seed words through the avalanche chain and mixes the process domain in at the final stage, returning the per-process salt or a typed refusal for empty seed material or a zero result.

## Tier 2: Silicon Reality

O(seed length): one mix64 per word plus one final mix64. Deterministic, and exactly domain-separated: distinct process domains with the same seed never produce equal results, which follows from the xor-then-permute construction and is pinned by the unit test's golden vectors and injectivity matrix; the Kani determinism harness (CS-b30) is registered for the same property, but its recorded run was resource-limited and did not discharge it (registry CS-b30, honest non-claim). The seed's secrecy is assumed by the caller; the diffuser is invertible and adds none.

## Silent Failure Checklist

1. Fallbacks: none; refusals leave no state behind (the function is stateless).
2. Truncation: none; each word contributes exactly once.
3. Wrapping: wrapping arithmetic is the documented mixer arithmetic, never a panic.
4. Error codes: InvalidArgument for an empty seed slice; ZeroSalt when the derived word is zero.
