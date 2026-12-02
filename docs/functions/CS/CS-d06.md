# civ-boot PagePlan::build

Function ID: CS-d06 (domain CS)

## Tier 1: Beginner

Validates the caller's list of initial mapping intents and returns the read-only plan the real page-table writer will consume: every address must be canonical, every address, length, and physical base must be page aligned, the whole mapped range must stay canonical (the last byte decides), no mapping may be both writable and executable, and no two mappings may cover overlapping virtual memory. The first failing check's error is returned and nothing is built.

## Tier 2: Silicon Reality

O(n) field checks plus O(n^2) pairwise overlap comparisons (disclosed quadratic scan; the sort-then-sweep alternative is an optimization opportunity outside this increment's ticket range): the range end is computed in u128 and compared against the domain limit so an end at the top of the address space is exact, and the intersection predicate widens both endpoints to u128. No allocation, no writes to caller memory, the plan borrows the validated slice.

## Silent Failure Checklist

1. Fallbacks: none; a rejected intent list yields no plan and no partial data.
2. Truncation: not applicable (no byte decoding); the length is compared, never truncated.
3. Wrapping: range ends are u128 additions, total by construction; the page-sum accessor it feeds uses wrapping u64 accumulation that disjoint validated page-multiple ranges bound below the wrap point (documented unreachable).
4. Error codes: MapNotCanonical (address, range end, domain top), MapNotAligned (vaddr, length, phys), WxViolation, MapOverlap, in the documented order.
