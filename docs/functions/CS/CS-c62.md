# civ-rng test_error_taxonomy_and_claim_bounds

Function ID: CS-c62 (domain CS)

## Tier 1: Beginner

Claim-bound and error-classification matrix: claims of 0, the sample width, and out-of-range values; empty and oversized backings; display strings.

## Tier 2: Silicon Reality

Adversarial integration test test_error_taxonomy_and_claim_bounds pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
