# civ-boot apply_relocations

Function ID: CS-d05 (domain CS)

## Tier 1: Beginner

Patches a batch of base-relative relocations into the loaded image, all or nothing: every entry's target must be eight-byte aligned, lie inside some loaded segment, and lie inside the destination window before any write happens; then each slot receives the wrapping sum of the load delta and the entry's addend, in batch order, so a later entry sharing a slot wins. On any rejection the destination is byte-identical.

## Tier 2: Silicon Reality

O(entries times segments) validation: each target is checked against every segment's containment predicate (two compares and one guarded subtraction) plus one alignment modulo and one checked buffer containment; the apply pass is one bounds-checked eight-byte little-endian store per entry. The value is delta.wrapping_add(addend), total at the u64 boundary by construction. No allocation.

## Silent Failure Checklist

1. Fallbacks: none; a failed batch writes nothing and returns no partial success.
2. Truncation: a target whose eight-byte span leaves the loaded image or the destination buffer fails closed as RelocOutsideSegment before any write.
3. Wrapping: the stored value is the documented wrapping u64 sum; the buffer containment uses checked arithmetic, and the slot offset is proven before the store.
4. Error codes: RelocMisaligned and RelocOutsideSegment (outside the segment, below the buffer base, past the buffer end), with the destination untouched on every rejection.
