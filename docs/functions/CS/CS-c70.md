# civ-rng test_mix64_injective_and_avalanche

Function ID: CS-c70 (domain CS)

## Tier 1: Beginner

mix64 golden values, injectivity over a swept range, avalanche bit-flip statistics.

## Tier 2: Silicon Reality

Adversarial integration test test_mix64_injective_and_avalanche pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
