# test_vector_allocation_lifecycle

Function ID: CS-c72 (domain CS)

## Tier 1: Beginner

A test that the fresh allocator reserves exactly the CPU-exception range plus the syscall vector, hands out the lowest free vector first, skips the syscall vector in the lowest-free order, refuses reserved and in-use specific claims, and exhausts after exactly 223 claims.

## Tier 2: Silicon Reality

Pins the reservation policy (33 set bits at construction), the deterministic lowest-free sequence around the syscall hole, and the exact exhaustion bound 256 minus 33; the exhaustion sweep performs the remaining 223 claims and asserts None plus a full bitmap afterward.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: VectorReserved and VectorInUse are the only acceptable specific-claim refusals; None is the only exhaustion answer.
