# test_typed_alloc_stamp_and_finalize

Function ID: MEM-c28 (domain MEM)

## Tier 1: Beginner

Adversarial typed lifecycle matrix (ticket CEP-105): the stamp is the allocating type's tag, matching finalize runs the destructor on the live bytes and clears the stamp, the untyped path stamps the null marker, an untyped slot is outside every typed destructor's reach, and a rolled-back constructor leaves no stamp with the slot reusable at the list head.

## Tier 2: Silicon Reality

Host test target; offline; lifecycle-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the destructor observation is byte-exact.
2. Truncation: the probe bytes are the exact slot extent.
3. Wrapping: the tag values are the exact digests.
4. Error codes: TypeMismatch for the untyped-slot finalize; InvalidArgument propagated from a failing constructor.
