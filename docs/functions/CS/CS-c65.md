# civ-rng test_drain_requires_min_seed_bits

Function ID: CS-c65 (domain CS)

## Tier 1: Beginner

Seeding gate: drain refused below the minimum, state unchanged.

## Tier 2: Silicon Reality

Adversarial integration test test_drain_requires_min_seed_bits pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
