# RngPolicy::refill_needed

Function ID: CS-a90 (domain CS)

## Tier 1: Beginner

Returns the collection-scheduling signal: accounted bits strictly below the low-water mark.

## Tier 2: Silicon Reality

O(1): one comparison. Pure accounting signal; leaks no sample material.

## Silent Failure Checklist

1. Fallbacks: none; total boolean predicate.
2. Truncation: none.
3. Wrapping: none; comparison only.
4. Error codes: none; boolean verdict.
