# civ-rng test_derive_salt_determinism_and_domain_separation

Function ID: CS-c69 (domain CS)

## Tier 1: Beginner

Determinism on equal inputs, separation across domains, refusals on empty seed and zero salt.

## Tier 2: Silicon Reality

Adversarial integration test test_derive_salt_determinism_and_domain_separation pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
