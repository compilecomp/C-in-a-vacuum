# test_stats_consistency

Function ID: CS-c29 (domain CS)

## Tier 1: Beginner

A test that the accounting counter, the direct-inspection popcount, and the capacity subtraction agree across a mixed operation sequence.

## Tier 2: Silicon Reality

Two sources of truth (counter and popcount witness) plus the capacity identity allocated + free == capacity; disagreement is detectable corruption, not silent drift (standards 66.1).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; the witnesses are total.
