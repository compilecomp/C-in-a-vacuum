# Bitmap::find_zero_run

Function ID: MEM-a07 (domain MEM)

## Tier 1: Beginner

Finds the lowest position where a run of consecutive free bits fits in a window, or reports that none fits.

## Tier 2: Silicon Reality

One fused pass: each word is loaded at most once, and within the loaded word the cursor passes every zero-run segment and every set bit at most once; verification of the pending run and the skip past each conflicting set bit share the same load, eliminating the separate verifier pass of the pre-fusion implementation (ticket CEP-12 closed at this increment). Lower-bound argument: returning position p requires excluding every earlier origin, which requires loading every word up to p at least once; the fused scan loads each word at most once, so the load count matches the lower bound for an in-bitmap search.

## Silent Failure Checklist

1. Fallbacks: none; Ok(None) is the specified no-fit answer, not degradation.
2. Truncation: none beyond the bounds-checked word indexing shared with find_zero; pending-run counting clamps to the limit so bits beyond the window are never counted.
3. Wrapping: the in-word cursor advances past each set bit with an exact count; word-base arithmetic stays below capacity by the bounds contract; run accumulation cannot exceed the limit clamp.
4. Error codes: InvalidArgument for zero run length or structural bound violations; every other outcome is Some(origin) or None by construction, which the fused-run Kani harness pins against a naive first-fit reference.
