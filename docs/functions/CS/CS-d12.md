# civ-boot test_relocation_rejects_misaligned_outside_and_stays_atomic

Function ID: CS-d12 (domain CS)

## Tier 1: Beginner

Attacks the relocation gate: a target one byte past the alignment, a target at the segment's exclusive end, a target below the destination base, a target on the next page outside the segment, and a valid entry followed by an invalid one in one batch must each fail with the exact named error and leave the destination byte-identical to the post-load snapshot.

## Tier 2: Silicon Reality

O(1) test runtime: one image construction, one load, and five batch attempts each followed by a full Vec equality comparison against the snapshot (the atomicity witness); the mixed batch isolates the two-pass shape, proving no write precedes full validation.

## Silent Failure Checklist

1. Fallbacks: none; a failed batch never half-applies (asserted by the snapshot comparison).
2. Truncation: the past-segment and below-base arms are the scenario's targets.
3. Wrapping: none exercised.
4. Error codes: RelocMisaligned and RelocOutsideSegment asserted by exact equality, including for the mixed batch.
