# FrameAllocator::alloc

Function ID: MEM-a02 (domain MEM)

## Tier 1: Beginner

Hands out one free physical frame. Call it repeatedly to get distinct frames until the window is used up, then it reports exhaustion. Freeing a frame makes it the next one returned.

## Tier 2: Silicon Reality

The cyclic scan anchored at the rotating hint covers the whole window in one pass, [from, limit) then [0, from), loading each bitmap word at most once per call; the common case (hint on a freed hole) is one word load, one bit set, one counter increment. Worst case is O(count/64) word loads with no word re-loaded (ticket CEP-11 closed at this increment). Constant-time allocation would need auxiliary free-list state outside the bitmap (per-CPU page caches, design.md 4.1), a structure change deferred to that increment. Frame-number reconstruction uses checked addition; the proof harness covers uniqueness across the full bound.

## Silent Failure Checklist

1. Fallbacks: none; the cyclic scan is a single explicit control flow covering the whole window, not a slow-path fallback.
2. Truncation: none; indices are u64 throughout, and the usize cast for word indexing is bounds-checked by capacity.
3. Wrapping: allocated counter cannot exceed frame_count (invariant proven); base_frame + index uses checked_add mapped to Overflow; scan_hint < frame_count is debug-asserted per Law 3.
4. Error codes: Exhausted when the full cycle finds no zero bit; InvalidArgument only if an internal bound is violated, which the Kani harness asserts unreachable.
