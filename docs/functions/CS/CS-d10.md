# civ-boot test_segment_load_rejects_out_of_buffer_and_overlap

Function ID: CS-d10 (domain CS)

## Tier 1: Beginner

Attacks the loader's placement contract: a segment below the destination base, a segment past the window end, a memory size wider than the window, and two segments aliasing the same page must each fail with the exact named error and leave the destination byte-identical (a sentinel fill proves nothing was written). Two disjoint segments then load with the exact entry, count, and image top.

## Tier 2: Silicon Reality

O(1) test runtime: five image constructions, five load attempts, and full-destination sentinel scans after every rejection (the transactionality witness); the overlap arm uses identical geometry for both segments so the alias is unambiguous, and the happy path pins the top as the second segment's end.

## Silent Failure Checklist

1. Fallbacks: none; a rejected load never leaves a partial write (asserted by the sentinel scan).
2. Truncation: the below-base and past-end arms are the scenario's targets.
3. Wrapping: none exercised beyond the loader's internal checked arithmetic.
4. Error codes: SegmentNotInBuffer (three classes) and SegmentOverlap asserted by exact equality.
