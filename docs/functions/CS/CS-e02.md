# civ-boot proof_segment_load_transactional

Function ID: CS-e02 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a two-segment image with symbolic file offsets, sizes, second-segment type, and page placement inside a one-page-plus-eight-byte destination: loading never crashes, succeeds exactly when the second segment is absent or on the second page (no overlap), leaves every destination byte at the sentinel on rejection, and on success places exactly the file bytes followed by zeros with an exact entry, top, and count. The expected content is recomputed per byte from the image, not from the loader.

## Tier 2: Silicon Reality

Bounded model: one 184-byte symbolic image over a valid header, two phdr writes, eight symbolic payload bytes, one symbolic sentinel, a one-page-plus-eight destination, and a per-byte oracle loop; unwind bound four thousand three hundred. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the transactional sentinel comparison is the all-or-nothing witness.
2. Truncation: the below-base and beyond-end fit arms are outside this two-page model and covered by the unit matrix.
3. Wrapping: the top oracle uses plain addition under the bounded geometry; the wrapped end cannot occur inside the model.
4. Error codes: SegmentOverlap is pinned by the exact acceptance iff; SegmentNotInBuffer is pinned by the unit matrix.
