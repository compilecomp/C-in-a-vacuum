# test_vector_free_semantics

Function ID: CS-c73 (domain CS)

## Tier 1: Beginner

A test that a claimed vector frees exactly once, a double free is refused, reserved-range frees are refused, and every refusal leaves the bitmap population unchanged.

## Tier 2: Silicon Reality

Pins the transactional contract of the free path with the population count as the witness: the successful release drops it by exactly one, and neither the double free nor the reserved releases move it; a freed vector is re-claimable at the same number.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: VectorNotAllocated for double frees and free vectors; VectorReserved for the exception range and the syscall vector.
