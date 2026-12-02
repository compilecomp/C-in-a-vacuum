# civ-boot load_segments

Function ID: CS-d04 (domain CS)

## Tier 1: Beginner

Places every loadable segment of a validated image into the caller's memory window, all or nothing: first every segment is proven to fit inside the window and no two segments' memory ranges intersect, and only then are file bytes copied and each segment's remaining memory tail zeroed. On any rejection the destination is byte-identical to the caller's input; on success the result carries the entry address, the top of the placed image, and the placed count.

## Tier 2: Silicon Reality

O(l^2) validation comparisons over the load count plus O(total file plus memory bytes) of traffic: the copy is one slice copy per segment and the tail one slice fill, both guarded by the validation pass so every index is pre-proven in range. The intersection predicate widens to u128 so the endpoint arithmetic is total at the u64 boundary; the image top is a running maximum of wrapping segment ends. No allocation.

## Silent Failure Checklist

1. Fallbacks: none; a failed load leaves no partial placement and returns no result record.
2. Truncation: a segment whose range leaves the destination window fails closed as SegmentNotInBuffer before any byte moves.
3. Wrapping: the fit check uses checked u64 arithmetic on the relative offset plus memory size; the top computation uses wrapping u64 addition, which is exact for the domain-bounded ends it sees (documented, unreachable as a defect).
4. Error codes: SegmentNotInBuffer (below base, beyond end, unresolvable index) and SegmentOverlap, with the destination untouched on every rejection.
