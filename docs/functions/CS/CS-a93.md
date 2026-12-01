# VectorAllocator::free

Function ID: CS-a93 (domain CS)

## Tier 1: Beginner

Releases one claimed vector back to the allocatable space. Releasing a reserved vector or a vector that is not claimed (a double free) is refused with a typed error and the bitmap is left unchanged.

## Tier 2: Silicon Reality

The reserved predicate and the taken probe both precede the single bit clear, so the release is exact and every refusal is transactional. A double free would let two future owners claim one vector; a reserved release would corrupt CPU-exception delivery (design.md 3.7 shares the low range). This is the vector-space analog of the design.md 4.5 no-double-free obligation, pinned by Kani harness CS-b32.

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error, never a silent no-op.
2. Truncation: none; the u8 argument cannot name a vector outside the space.
3. Wrapping: none; the index arithmetic is within the fixed bitmap geometry.
4. Error codes: VectorReserved for policy-withheld vectors; VectorNotAllocated for free vectors including double frees.
