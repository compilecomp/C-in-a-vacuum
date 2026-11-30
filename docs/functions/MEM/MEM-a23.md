# test_find_zero_cyclic_rejects_degenerate_range

Function ID: MEM-a23 (domain MEM)

## Tier 1: Beginner

A test that the cyclic scan rejects empty and inverted ranges with InvalidArgument instead of returning anything.

## Tier 2: Silicon Reality

Four degenerate cases: from == limit, from > limit, from == limit == capacity, and limit beyond capacity; all must classify as InvalidArgument. The rejection keeps the head and wrap segments disjoint, which is the precondition the single-load-per-word guarantee relies on; accepting a degenerate range would re-scan overlapping bits.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: the capacity+1 case uses bits_capacity directly so no arithmetic wraps.
4. Error codes: InvalidArgument is the only acceptable classification; anything else fails the test.
