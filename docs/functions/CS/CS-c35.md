# test_stack_validation_rejects_bad_args

Function ID: CS-c35 (domain CS)

## Tier 1: Beginner

Checks that a misaligned base, a zero size, a non-page-multiple size, and an unrepresentable range are each rejected with the exact typed error, and that the boundary values are accepted.

## Tier 2: Silicon Reality

O(1) assertions over six constructions: misaligned base (with size-precedence pinned), zero size, page-minus-one size, overflow range, a zero base, and the highest representable range with top pinned exactly.

## Silent Failure Checklist

1. Fallbacks: none; every construction is asserted to an exact outcome.
2. Truncation: none.
3. Wrapping: the overflow case is the classified StackOverflow rejection, never a panic.
4. Error codes: StackMisaligned, StackSizeInvalid, StackOverflow, each with its exact trigger pinned.
