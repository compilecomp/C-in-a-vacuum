# test_find_zero_cyclic_matches_two_segment

Function ID: MEM-a22 (domain MEM)

## Tier 1: Beginner

A test that runs the cyclic scan and the old two-segment search side by side over adversarial bit patterns and every hint and limit combination, and requires the same answer every time.

## Tier 2: Silicon Reality

Deterministic adversarial pattern matrix (all-ones, all-zeros, alternating, one mixed LCG word) across one- to four-word bitmaps, hints stepped by 7 and limits stepped by 1, comparing find_zero_cyclic against find_zero(from, limit) or-else find_zero(0, from); the Kani harness MEM-a20h covers the same property over symbolic states within its two-word bound, so the matrix's extra word counts are the deliberate complement.

## Silent Failure Checklist

1. Fallbacks: none; both scans run on the same backing store per case.
2. Truncation: the matrix covers from < limit strictly, matching the cyclic contract.
3. Wrapping: limits are clamped to the bitmap capacity per case.
4. Error codes: any expect failure aborts the test; divergence prints the failing from/limit pair.
