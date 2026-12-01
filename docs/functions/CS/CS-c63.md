# civ-rng test_entropy_cap_fail_closed

Function ID: CS-c63 (domain CS)

## Tier 1: Beginner

Cap accounting: accepted sums up to the cap, refusal above, refusal changes nothing.

## Tier 2: Silicon Reality

Adversarial integration test test_entropy_cap_fail_closed pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
