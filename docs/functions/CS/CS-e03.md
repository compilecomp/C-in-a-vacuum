# civ-boot proof_relocation_batch_transactional

Function ID: CS-e03 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a loaded one-segment image and a two-entry batch whose targets come from a five-value menu (aligned, interior, misaligned, one-past, next page) with fully symbolic addends, delta, and sentinel: the batch never crashes, succeeds exactly when both targets are aligned, inside the segment, and inside the destination, leaves the destination byte-identical to the post-load snapshot on rejection, and on success writes exactly the little-endian wrapping delta-plus-addend per entry with later entries winning in order.

## Tier 2: Silicon Reality

Bounded model: one 128-byte symbolic image over a valid header, a segment of memory size eight or sixteen, a sixteen-byte destination, two symbolic targets from the menu, and an independent eight-byte oracle writer; unwind bound one hundred twenty-eight. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the snapshot comparison is the atomicity witness.
2. Truncation: the one-past and next-page menu entries are the scenario's escaping targets.
3. Wrapping: the oracle recomputes the wrapping u64 sum independently and writes it with its own codec.
4. Error codes: RelocMisaligned and RelocOutsideSegment are pinned by the exact acceptance iff.
