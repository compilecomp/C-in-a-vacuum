# RngPolicy::can_seed

Function ID: CS-a89 (domain CS)

## Tier 1: Beginner

Decides whether the pool may be drained for seeding: the ledger must hold the seed minimum and both health tests must be Healthy.

## Tier 2: Silicon Reality

O(1) pure predicate over the accounting triple and the two health verdicts. Forged bit counts above the cap are treated as unseedable, consistent with the fail-closed pool that cannot produce them.

## Silent Failure Checklist

1. Fallbacks: none; the predicate is total over its inputs.
2. Truncation: none.
3. Wrapping: none; comparisons only.
4. Error codes: none; boolean verdict.
