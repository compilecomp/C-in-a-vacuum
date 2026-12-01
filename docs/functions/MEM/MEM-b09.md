# proof_handle_fail_closed

Function ID: MEM-b09 (domain MEM)

## Tier 1: Beginner

A Kani harness proving any u64 handle presented to free or slot_mut either matches the one live slot or fails closed with a typed error and no state mutation, and the double free of the accepted handle is refused transactionally.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot slab with one live allocation and a symbolic full-u64 raw handle: the access path and the free path each classify, the accepted handle is proven to be exactly the live handle, the immediate double free is asserted to classify SlotNotLive with the counter restored, and the rejected path is asserted to leave the control snapshot bit-for-bit unchanged (tuple equality over counter, free head, and metadata). Unwind 16.

## Silent Failure Checklist

1. Fallbacks: none; the three error variants are the complete outcome space for non-matching handles.
2. Truncation: the low-32-bit index is bounds-checked, not truncated, at resolution.
3. Wrapping: the freed slot's generation is asserted to be exactly the pre-free generation plus one.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle; a panic in the harness means an unclassified outcome escaped.
