# Bitmap::find_zero_cyclic

Function ID: MEM-a20 (domain MEM)

## Tier 1: Beginner

Finds the lowest free bit starting at a hint position, and if the region from there to the end holds none, wraps around and searches from the beginning up to the hint. One call always covers the whole window.

## Tier 2: Silicon Reality

Single-pass cyclic scan over [from, limit) then [0, from): the head word is loaded once and masked for the head segment, its bits below the hint are re-checked from the same load in the wrap segment, and every other word is loaded exactly once, so the whole cycle costs one load per word with no re-load of the boundary word (ticket CEP-11 closed at this increment). The observable result is exactly the two-segment composition find_zero(from, limit) or-else find_zero(0, from), pinned by a Kani harness over symbolic two-word bitmaps. Lower-bound argument: a cyclic hinted scan must examine every word in cyclic order up to the answer, and this implementation performs exactly that many loads.

## Silent Failure Checklist

1. Fallbacks: none; the wrap segment is part of the specified single-cycle contract, not a fallback.
2. Truncation: a candidate at or beyond limit in the head or middle segment falls through to the wrap segment rather than truncating the search.
3. Wrapping: the wrap segment covers [0, from) exactly; the tail mask (1 << head_position) - 1 keeps head and wrap segments disjoint by construction.
4. Error codes: InvalidArgument when from >= limit (the degenerate range that would overlap segments) or limit exceeds capacity; Ok(None) means every bit of the cycle is set.
