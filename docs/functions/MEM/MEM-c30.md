# test_typed_null_tag_refusal

Function ID: MEM-c30 (domain MEM)

## Tier 1: Beginner

Adversarial null-tag matrix (ticket CEP-105): a type overriding its digest to the null marker is refused at typed allocation (the collision with the untyped stamp), the refusal is transactional, and a null-tag destructor never matches a stamped slot.

## Tier 2: Silicon Reality

Host test target; offline. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the collision is a typed refusal.
2. Truncation: the tag comparison is exact.
3. Wrapping: the null marker is the fixed encoding.
4. Error codes: InvalidArgument at the collision; TypeMismatch at the destructor arm.
