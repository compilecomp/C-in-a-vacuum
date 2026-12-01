# VectorAllocator::allocate

Function ID: CS-a91 (domain CS)

## Tier 1: Beginner

Claims the lowest free interrupt vector in the 256-vector x86-64 space, marks it taken, and returns its number; returns None when the allocatable space is exhausted. Reserved vectors (CPU exceptions below 32 plus the syscall vector) are never returned.

## Tier 2: Silicon Reality

Lowest-free-first over the 4-word caller bitmap: full words are skipped, the first non-full word is probed with a trailing-zeros scan, and the bit set is fused with the hand-out. The reservation bits stamped at construction keep every reserved vector out of every result, and a successful claim proves the bit was clear, so no two live claims can share a vector (pinned by Kani harness CS-b32). Exhaustion returns None with no bit written.

## Silent Failure Checklist

1. Fallbacks: none; None is the exhaustion answer, not a fallback path.
2. Truncation: none; the vector space is exactly the u8 space the bitmap covers.
3. Wrapping: none; word and bit indices are bounded by the fixed 4x64 geometry.
4. Error codes: the Option distinguishes success from exhaustion; typed refusals live on the specific-claim and free paths.
