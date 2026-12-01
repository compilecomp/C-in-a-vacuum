# civ-rng test_repetition_count_verdicts

Function ID: CS-c67 (domain CS)

## Tier 1: Beginner

Repetition health: streak build-up, cutoff verdict, recovery after a different sample.

## Tier 2: Silicon Reality

Adversarial integration test test_repetition_count_verdicts pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
