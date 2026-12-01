# civ-rng test_drain_exactness_refill_ring_reset

Function ID: CS-c66 (domain CS)

## Tier 1: Beginner

Drain exactness: consumed counts equal the ledger; counters reset; refill writes slot zero.

## Tier 2: Silicon Reality

Adversarial integration test test_drain_exactness_refill_ring_reset pins the documented behavior.

## Silent Failure Checklist

1. Fallbacks: none; the test fails on any deviation.
2. Truncation: none; exact values are asserted.
3. Wrapping: boundary inputs are asserted explicitly.
4. Error codes: typed errors are asserted by variant.
