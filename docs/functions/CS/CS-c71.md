# civ-rng test_policy_seed_and_refill_decisions

Function ID: CS-c71 (domain CS)

## Tier 1: Beginner

Policy boundary sweep at the seed minimum and the low-water mark, health-verdict gating, forged over-cap counts.

## Tier 2: Silicon Reality

Adversarial integration test test_policy_seed_and_refill_decisions pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
