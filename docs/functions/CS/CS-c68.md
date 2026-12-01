# civ-rng test_adaptive_proportion_window_verdicts

Function ID: CS-c68 (domain CS)

## Tier 1: Beginner

Proportion health: window tracking, cutoff verdict, rollover resets the tracked value.

## Tier 2: Silicon Reality

Adversarial integration test test_adaptive_proportion_window_verdicts pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
