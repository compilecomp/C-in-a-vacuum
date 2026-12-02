# proof_inode_extents_validated

Function ID: CS-e29 (domain CS)

## Tier 1: Beginner

A machine-checked argument that a forged inode cannot reach the I/O paths: for every symbolic extent array (four extents, blocks and lengths below 40) and every symbolic size below 2048 encoded through the shipped codec, the parser accepts exactly when every extent is canonical and inside the data geometry, no two extents overlap, and the size fits the capacity, with the exact first-failure error otherwise and an exact field round-trip on acceptance.

## Tier 2: Silicon Reality

Kani bounded model check: one proof geometry (64-byte blocks, 16 blocks, data start 10), the record's mode, reserved bytes, and checksum are canonical by construction (those arms are unit-pinned), and the reference classifier mirrors the documented check order; unwind 48; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; acceptance and every rejection arm are asserted exact against the classifier.
2. Truncation: the codec-valid record covers the full 36-byte image with no truncation.
3. Wrapping: extent end sums run in u64 in both the parser and the classifier.
4. Error codes: GeometryInconsistent (non-canonical extent), ExtentOutOfRange, ExtentOverlap, SizeExceedsCapacity asserted in the documented order.
