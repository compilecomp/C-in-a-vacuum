# test_alloc_cyclic_hint_reuses_freed_frame

Function ID: MEM-a25 (domain MEM)

## Tier 1: Beginner

A test that filling the allocator reports exhaustion, and that freeing one frame makes exactly that frame the next one handed out.

## Tier 2: Silicon Reality

A 128-frame window (two bitmap words) is filled completely, exhaustion is asserted, then frame 70 is freed (planting the scan hint on it) and the next alloc must return exactly frame 70 before exhaustion returns; this pins the O(1) hot path of the cyclic scan end to end through the allocator API, complementing the bitmap-level equivalence tests.

## Silent Failure Checklist

1. Fallbacks: none; the reuse is direct, not a fallback path.
2. Truncation: none; frame numbers are reconstructed through the same checked arithmetic as production.
3. Wrapping: the hole index 70 sits mid-window away from both word boundaries.
4. Error codes: Exhausted is asserted at both full-capacity points; any other classification fails the test.
