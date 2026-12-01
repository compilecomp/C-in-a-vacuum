# civ-rng test_pool_capacity_exhaustion

Function ID: CS-c64 (domain CS)

## Tier 1: Beginner

Ring capacity: exact exhaustion at the backing length, refusal thereafter, transactional.

## Tier 2: Silicon Reality

Adversarial integration test test_pool_capacity_exhaustion pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
