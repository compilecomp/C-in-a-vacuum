# VectorAllocator::allocate_specific

Function ID: CS-a92 (domain CS)

## Tier 1: Beginner

Claims one caller-named vector if it is free and outside the reserved ranges; a reserved or already-claimed vector is refused with a typed error and the bitmap is left unchanged.

## Tier 2: Silicon Reality

The reservation predicate (below RESERVED_LOW or equal to SYSCALL_VECTOR) and the in-use probe both precede the single bit write, so every refusal is transactional. Named claims are the path MSI/MSI-X configuration (design.md 1.2) and the syscall entry draw from the shared space; the fail-closed checks keep two owners off one vector and keep exception vectors unpolluted (pinned by Kani harness CS-b32).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error, never a silent substitute vector.
2. Truncation: none; the u8 argument cannot name a vector outside the 256-vector space.
3. Wrapping: none; the index shift and mask are within the fixed bitmap geometry.
4. Error codes: VectorReserved for policy-withheld vectors; VectorInUse for live claims; both leave the bit identical.
